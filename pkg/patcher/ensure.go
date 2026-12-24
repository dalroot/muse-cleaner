package patcher

import (
	"fmt"
	"os"
	"path/filepath"
)

// EnsureReport is the one-click gate repair outcome: what Analyze found,
// what AutoFix did about it, and the verified final state. The user never
// runs Restore/Patch by hand; a legacy-wrong install (old patch set:
// wrong nullable IL, suppressed presenter) is detected and repaired
// inside the same atomic operation.
type EnsureReport struct {
	Before    *DirReport
	After     *DirReport
	Presenter PresenterReport
	Action    string // "already-patched" | "patched" | "restored+patched"
	Detail    string
}

type dirSnapshot struct {
	files map[string][]byte // name -> bytes, nil value = absent
}

func snapshotDir(dir string) (*dirSnapshot, error) {
	s := &dirSnapshot{files: map[string][]byte{}}
	for _, t := range patchTargets() {
		for _, suffix := range []string{"", ".musebak", ".musebak.json"} {
			name := t.FileName + suffix
			data, err := os.ReadFile(filepath.Join(dir, name))
			switch {
			case err == nil:
				s.files[name] = data
			case os.IsNotExist(err):
				s.files[name] = nil
			default:
				return nil, fmt.Errorf("snapshot %s: %w", name, err)
			}
		}
	}
	return s, nil
}

// restoreSnapshot puts every snapshotted file back byte-exact (or removes
// files that were absent), verifying hashes. This is the overall rollback
// for EnsurePatchedDir: any failure leaves the install exactly as found,
// never half-restored or half-patched.
func (s *dirSnapshot) restore(dir string) error {
	var errs []string
	for name, data := range s.files {
		path := filepath.Join(dir, name)
		if data == nil {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("%s remove: %v", name, err))
			}
			continue
		}
		if verifyFileHash(path, sha256Hex(data)) == nil {
			continue
		}
		if err := writeFileAtomic(path, data); err != nil {
			errs = append(errs, fmt.Sprintf("%s restore: %v", name, err))
			continue
		}
		if err := verifyFileHash(path, sha256Hex(data)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("snapshot rollback incomplete: %v", errs)
	}
	return nil
}

// EnsurePatchedDir brings an install to the verified patched state in one
// operation, whatever state it starts in:
//
//   - already patched (Analyze green + presenter intact): no-op.
//   - patchable (clean or partly patched, every gate matched): Patch.
//   - legacy-wrong / blocked with hash-verified backups (e.g. 56 patched
//   - 4 missing nullable from the old patch set, presenter suppressed):
//     Restore from the verified backups, then Patch 60/60.
//   - blocked without verified backups: fail-closed, nothing touched.
//
// Any failure after the first write rolls the whole directory back to the
// exact pre-call bytes (DLLs, backups, sidecars), hash-verified. Success
// is only reported after a fresh Analyze reads patched and the presenter
// reads intact; anything else is an error, never a false green.
func EnsurePatchedDir(dir string) (*EnsureReport, error) {
	before := AnalyzeDir(dir)
	pres := CheckRegionRefusalPresenterDir(dir)
	rep := &EnsureReport{Before: before, Presenter: pres}

	legacyIL := hasLegacyInvalidIL(dir)
	// PresenterUnknown (renamed in a future build) is a warning, not a
	// lock (P1-5); only proven suppression forces repair.
	if before.Verdict == VerdictPatched && pres.State != PresenterSuppressed && !legacyIL {
		rep.After = before
		rep.Action = "already-patched"
		rep.Detail = before.Summary() + "; presenter " + string(pres.State)
		return rep, nil
	}

	// Decide the repair path before touching anything.
	needRestore := before.Verdict == VerdictBlocked || pres.State == PresenterSuppressed || legacyIL
	if needRestore {
		for _, fr := range before.Files {
			if !fr.BackupVerified {
				return rep, fmt.Errorf("fail-closed: %s needs restore+patch (%s; presenter %s) but its .musebak backup is not hash-verified; refusing to guess",
					fr.FileName, before.Summary(), pres.State)
			}
		}
	} else if before.Verdict != VerdictPatchable {
		return rep, fmt.Errorf("fail-closed: Analyze blocked (%s): %s", before.Summary(), before.BlockedDetail())
	}

	snap, err := snapshotDir(dir)
	if err != nil {
		return rep, err
	}
	fail := func(cause error) (*EnsureReport, error) {
		if rbErr := snap.restore(dir); rbErr != nil {
			return rep, fmt.Errorf("%w; OVERALL ROLLBACK INCOMPLETE: %v", cause, rbErr)
		}
		return rep, fmt.Errorf("%w; rolled back to exact pre-AutoFix bytes, hashes verified", cause)
	}

	if needRestore {
		if _, err := RestoreUnpackedDir(dir); err != nil {
			return fail(fmt.Errorf("restore legacy install: %w", err))
		}
		rep.Action = "restored+patched"
	} else {
		rep.Action = "patched"
	}
	if _, err := PatchUnpackedDir(dir, false); err != nil {
		return fail(fmt.Errorf("patch after %s: %w", rep.Action, err))
	}

	after := AnalyzeDir(dir)
	presAfter := CheckRegionRefusalPresenterDir(dir)
	rep.After = after
	rep.Presenter = presAfter
	if after.Verdict != VerdictPatched {
		return fail(fmt.Errorf("post-repair Analyze not patched (%s): %s", after.Summary(), after.BlockedDetail()))
	}
	if presAfter.State == PresenterSuppressed {
		return fail(fmt.Errorf("post-repair presenter suppressed: %s", presAfter.Detail))
	}
	if hasLegacyInvalidIL(dir) {
		return fail(fmt.Errorf("post-repair legacy invalid-IL gate still present"))
	}
	rep.Detail = fmt.Sprintf("%s -> %s; presenter %s", before.Summary(), after.Summary(), string(presAfter.State))
	return rep, nil
}
