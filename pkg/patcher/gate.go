package patcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EvidenceVersions records Muse builds the gate set was evidenced against.
// INFORMATIONAL ONLY: since the Analyze gate replaced the version list, no
// code path may accept or refuse a build because of its version string.
// An unknown version is patchable when Analyze matches every gate; a known
// version is refused when Analyze reports missing/ambiguous gates.
var EvidenceVersions = []string{"6.27.0.0", "6.36.100.0", "7.16.0.0"}

// IsEvidenceVersion reports whether v is a build with recorded gate
// evidence. It must never be used as an accept/refuse gate.
func IsEvidenceVersion(v string) bool {
	for _, ev := range EvidenceVersions {
		if ev == v {
			return true
		}
	}
	return false
}

// DirVerdict is the Analyze-based decision for a whole install directory.
type DirVerdict string

const (
	// VerdictPatched: every gate analyzes patched and every backup is
	// hash-verified. This is the only "green" state.
	VerdictPatched DirVerdict = "patched"
	// VerdictPatchable: every gate uniquely matched (patched or
	// unpatched); patching may proceed regardless of package version.
	VerdictPatchable DirVerdict = "patchable"
	// VerdictBlocked: at least one gate missing/ambiguous or a DLL
	// unreadable/unparseable. Fail-closed: never patch, never green,
	// whatever the package version claims.
	VerdictBlocked DirVerdict = "blocked"
)

// FileReport is one DLL's Analyze outcome inside a DirReport.
type FileReport struct {
	FileName       string
	Report         *AssemblyReport // nil when Err != nil
	Err            error
	BackupVerified bool // .musebak present, sidecar hash matches, version compatible
}

// DirReport is the four-state Analyze of all three DLLs in a directory.
// PackageVersion/EvidenceVersion are recorded for reporting and the
// version×gate matrix only; they do not influence Verdict.
type DirReport struct {
	Dir             string
	PackageVersion  string // "" when Muse.Root.exe version unreadable
	EvidenceVersion bool
	Files           []FileReport
	Patched         int
	Unpatched       int
	Missing         int
	Ambiguous       int
	Total           int
	Verdict         DirVerdict
}

// decideVerdict is the pure gate decision. Version is deliberately not an
// input: unknown version + all gates matched => patchable; known version +
// any missing/ambiguous => blocked; green only when all patched with
// verified backups.
func decideVerdict(patched, unpatched, missing, ambiguous, total int, allBackupsVerified, anyFileError bool) DirVerdict {
	if anyFileError || missing > 0 || ambiguous > 0 || total == 0 || patched+unpatched != total {
		return VerdictBlocked
	}
	if patched == total && allBackupsVerified {
		return VerdictPatched
	}
	return VerdictPatchable
}

// AnalyzeDir runs the four-state Analyze over Muse.{Auth,Root,Core}.dll in
// dir without modifying anything. It never fails on version: an unknown or
// unreadable package version is recorded, not refused.
func AnalyzeDir(dir string) *DirReport {
	rep := &DirReport{Dir: dir, PackageVersion: PackageVersionOf(dir)}
	rep.EvidenceVersion = IsEvidenceVersion(rep.PackageVersion)
	allBackups := true
	anyErr := false
	for _, t := range patchTargets() {
		fr := FileReport{FileName: t.FileName}
		dllPath := filepath.Join(dir, t.FileName)
		data, err := os.ReadFile(dllPath)
		if err != nil {
			fr.Err = err
			anyErr = true
			allBackups = false
			rep.Files = append(rep.Files, fr)
			rep.Total += len(t.Patches)
			rep.Missing += len(t.Patches)
			continue
		}
		ar, err := AnalyzeAssemblyBytes(data, t.Patches)
		if err != nil {
			fr.Err = err
			anyErr = true
			allBackups = false
			rep.Files = append(rep.Files, fr)
			rep.Total += len(t.Patches)
			rep.Missing += len(t.Patches)
			continue
		}
		fr.Report = ar
		fr.BackupVerified = backupVerified(dllPath, rep.PackageVersion)
		if !fr.BackupVerified {
			allBackups = false
		}
		rep.Patched += ar.Patched
		rep.Unpatched += ar.Unpatched
		rep.Missing += ar.Missing
		rep.Ambiguous += ar.Ambiguous
		rep.Total += ar.Total()
		rep.Files = append(rep.Files, fr)
	}
	rep.Verdict = decideVerdict(rep.Patched, rep.Unpatched, rep.Missing, rep.Ambiguous, rep.Total, allBackups, anyErr)
	return rep
}

// backupVerified: .musebak exists, sidecar hash matches it, and the
// sidecar's package version does not contradict the current package
// (a stale backup from before an in-place update must not make the new
// build read green, and restore would refuse it anyway).
func backupVerified(dllPath, pkgVersion string) bool {
	bakData, err := os.ReadFile(dllPath + ".musebak")
	if err != nil {
		return false
	}
	sc, ok := ReadSidecar(dllPath)
	if !ok || sc.SHA256 != sha256Hex(bakData) {
		return false
	}
	if sc.PackageVersion != "" && pkgVersion != "" && sc.PackageVersion != pkgVersion {
		return false
	}
	return true
}

// BlockedDetail lists every missing/ambiguous gate and file error, for
// fail-closed messages in CLI/GUI/watch.
func (r *DirReport) BlockedDetail() string {
	var bad []string
	for _, fr := range r.Files {
		if fr.Err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", fr.FileName, fr.Err))
			continue
		}
		for _, g := range fr.Report.Results {
			if g.State == GateMissing || g.State == GateAmbiguous {
				bad = append(bad, fmt.Sprintf("%s: %s [%s: %s]", fr.FileName, g.Name, g.State, g.Detail))
			}
		}
	}
	return strings.Join(bad, "; ")
}

// Summary is a one-line honest state for logs and GUI step details.
func (r *DirReport) Summary() string {
	ver := r.PackageVersion
	if ver == "" {
		ver = "unknown"
	}
	ev := "no recorded evidence"
	if r.EvidenceVersion {
		ev = "evidence version"
	}
	return fmt.Sprintf("Muse v%s (%s): gates patched=%d unpatched=%d missing=%d ambiguous=%d of %d -> %s",
		ver, ev, r.Patched, r.Unpatched, r.Missing, r.Ambiguous, r.Total, r.Verdict)
}

// MatrixEntry is one analyzed DLL set for the version×gate matrix.
type MatrixEntry struct {
	Label  string // provenance label, e.g. "rea-dlls" / "p0-fixture/clean"
	Report *DirReport
}

// GateMatrixMarkdown renders the version×gate matrix from Analyze results:
// one row per gate, one column per analyzed DLL set, cell = four-state
// result. Generated, never hand-edited: regenerate after any gate change.
func GateMatrixMarkdown(entries []MatrixEntry) string {
	var b strings.Builder
	b.WriteString("# ماتریس نسخه×گیت (تولید خودکار از Analyze چهارحالته)\n\n")
	b.WriteString("هر سلول نتیجهٔ Analyze روی همان مجموعه DLL است: patched / unpatched / missing / ambiguous.\n")
	b.WriteString("نسخه فقط برای ثبت است؛ دروازهٔ پذیرش/رد، خود Analyze است نه لیست نسخه.\n\n")
	// Header
	b.WriteString("| DLL | گیت |")
	for _, e := range entries {
		ver := e.Report.PackageVersion
		if ver == "" {
			ver = "نامشخص"
		}
		fmt.Fprintf(&b, " %s (v%s) |", e.Label, ver)
	}
	b.WriteString("\n|---|---|")
	for range entries {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	// Rows keyed by file+gate name, in patchTargets order.
	type key struct{ file, gate string }
	var order []key
	cells := map[key][]string{}
	for ci, e := range entries {
		for _, fr := range e.Report.Files {
			if fr.Report == nil {
				for _, t := range patchTargets() {
					if t.FileName != fr.FileName {
						continue
					}
					for _, gp := range t.Patches {
						k := key{fr.FileName, gp.Name}
						if _, seen := cells[k]; !seen {
							order = append(order, k)
							cells[k] = make([]string, len(entries))
						}
						cells[k][ci] = "missing (file error)"
					}
				}
				continue
			}
			for _, g := range fr.Report.Results {
				k := key{fr.FileName, g.Name}
				if _, seen := cells[k]; !seen {
					order = append(order, k)
					cells[k] = make([]string, len(entries))
				}
				cells[k][ci] = string(g.State)
			}
		}
	}
	for _, k := range order {
		fmt.Fprintf(&b, "| %s | %s |", k.file, strings.ReplaceAll(k.gate, "|", "\\|"))
		for _, c := range cells[k] {
			if c == "" {
				c = "—"
			}
			fmt.Fprintf(&b, " %s |", c)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## جمع‌بندی هر مجموعه\n\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "- **%s**: %s\n", e.Label, e.Report.Summary())
	}
	return b.String()
}
