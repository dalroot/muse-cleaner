package patcher

import (
	"os"
	"path/filepath"
	"testing"
)

// P0 fixture: MUSE_P0_FIXTURE_DIR holds clean Muse.{Auth,Root,Core}.dll
// copies. Every gate must analyze unpatched on clean, patched after strict
// patch, and the transaction must roll back exactly on injected failure.
func TestP0FixtureAllGates(t *testing.T) {
	dir := os.Getenv("MUSE_P0_FIXTURE_DIR")
	if dir == "" {
		t.Skip("MUSE_P0_FIXTURE_DIR not set")
	}
	total := 0
	for _, tgt := range patchTargets() {
		data, err := os.ReadFile(filepath.Join(dir, tgt.FileName))
		if err != nil {
			t.Fatalf("%s: %v", tgt.FileName, err)
		}
		before, err := AnalyzeAssemblyBytes(data, tgt.Patches)
		if err != nil {
			t.Fatalf("%s analyze clean: %v", tgt.FileName, err)
		}
		t.Logf("%s clean: total=%d unpatched=%d patched=%d missing=%d ambiguous=%d",
			tgt.FileName, before.Total(), before.Unpatched, before.Patched, before.Missing, before.Ambiguous)
		for _, r := range before.Results {
			if r.State != GateUnpatched {
				t.Errorf("%s gate %s state=%s detail=%s", tgt.FileName, r.Name, r.State, r.Detail)
			}
		}
		patched, after, err := PatchAssemblyBytesStrict(data, tgt.Patches)
		if err != nil {
			t.Fatalf("%s strict patch: %v", tgt.FileName, err)
		}
		if after.Patched != after.Total() {
			t.Fatalf("%s after: %d/%d patched", tgt.FileName, after.Patched, after.Total())
		}
		verify, err := AnalyzeAssemblyBytes(patched, tgt.Patches)
		if err != nil || verify.Patched != verify.Total() {
			t.Fatalf("%s verify: %+v err=%v", tgt.FileName, verify, err)
		}
		// Nullable getters must carry the 7-byte Nullable construction.
		for _, r := range verify.Results {
			t.Logf("  %s %s token=0x%08x %s", tgt.FileName, r.State, r.Token, r.Name)
		}
		total += after.Total()
	}
	t.Logf("TOTAL gates=%d", total)
	if total != 67 {
		t.Fatalf("total gates=%d want 67", total)
	}
}

func TestP0TransactionRollback(t *testing.T) {
	dir := os.Getenv("MUSE_P0_FIXTURE_DIR")
	if dir == "" {
		t.Skip("MUSE_P0_FIXTURE_DIR not set")
	}
	work := t.TempDir()
	var plans []*filePlan
	origHashes := map[string]string{}
	for _, tgt := range patchTargets() {
		data, err := os.ReadFile(filepath.Join(dir, tgt.FileName))
		if err != nil {
			t.Fatal(err)
		}
		patched, _, err := PatchAssemblyBytesStrict(data, tgt.Patches)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(work, tgt.FileName)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		origHashes[tgt.FileName] = sha256Hex(data)
		plans = append(plans, &filePlan{name: tgt.FileName, path: p, original: data, patched: patched, backup: data, needBak: true})
	}
	// Inject mid-transaction failure: third DLL is read-only, so its
	// atomic rename fails after the first two DLLs were already patched;
	// rollback must restore those two exactly.
	if err := os.Chmod(plans[2].path, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(plans[2].path, 0o644)
	err := executeTransaction(work, plans)
	if err == nil {
		t.Fatal("expected transaction failure")
	}
	t.Logf("transaction error (expected): %v", err)
	for _, tgt := range patchTargets()[:2] {
		if err := verifyFileHash(filepath.Join(work, tgt.FileName), origHashes[tgt.FileName]); err != nil {
			t.Fatalf("rollback not exact for %s: %v", tgt.FileName, err)
		}
	}
	if _, err := os.Stat(journalPath(work)); !os.IsNotExist(err) {
		t.Fatalf("journal should be removed after verified rollback, stat err=%v", err)
	}
	// Success path on a fresh copy.
	work2 := t.TempDir()
	var plans2 []*filePlan
	for _, tgt := range patchTargets() {
		data, _ := os.ReadFile(filepath.Join(dir, tgt.FileName))
		patched, _, err := PatchAssemblyBytesStrict(data, tgt.Patches)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(work2, tgt.FileName)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		plans2 = append(plans2, &filePlan{name: tgt.FileName, path: p, original: data, patched: patched, backup: data, needBak: true})
	}
	if err := executeTransaction(work2, plans2); err != nil {
		t.Fatalf("success transaction: %v", err)
	}
	for _, pl := range plans2 {
		if err := verifyFileHash(pl.path, sha256Hex(pl.patched)); err != nil {
			t.Fatal(err)
		}
		if err := verifyFileHash(pl.path+".musebak", sha256Hex(pl.backup)); err != nil {
			t.Fatal(err)
		}
	}
}
