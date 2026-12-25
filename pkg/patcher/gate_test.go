package patcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Analyze gate decision must not consult the version string at all:
// decideVerdict has no version input. These cases pin the semantics the
// version list used to (wrongly) decide.
func TestDecideVerdictVersionless(t *testing.T) {
	cases := []struct {
		name                             string
		patched, unpatched, missing, amb int
		total                            int
		backups, fileErr                 bool
		want                             DirVerdict
	}{
		{"unknown version, all gates matched unpatched", 0, 67, 0, 0, 67, false, false, VerdictPatchable},
		{"unknown version, all patched with backups", 67, 0, 0, 0, 67, true, false, VerdictPatched},
		{"all patched but backup unverified is not green", 67, 0, 0, 0, 67, false, false, VerdictPatchable},
		{"known version, one gate missing", 0, 66, 1, 0, 67, false, false, VerdictBlocked},
		{"known version, one gate ambiguous", 66, 0, 0, 1, 67, true, false, VerdictBlocked},
		{"file error blocks", 0, 0, 67, 0, 67, false, true, VerdictBlocked},
		{"partial patch, rest matched", 10, 57, 0, 0, 67, false, false, VerdictPatchable},
		{"empty gate set blocks", 0, 0, 0, 0, 0, true, false, VerdictBlocked},
	}
	for _, c := range cases {
		if got := decideVerdict(c.patched, c.unpatched, c.missing, c.amb, c.total, c.backups, c.fileErr); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	if !IsEvidenceVersion("6.36.100.0") || IsEvidenceVersion("9.99.0.0") {
		t.Fatal("evidence-version record wrong")
	}
}

// A directory with no readable Muse.Root.exe (unknown version) and garbage
// DLLs must be refused because Analyze cannot match gates — never because
// of the version — and Force must not override that.
func TestPatchBlockedByAnalyzeNotVersion(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"Muse.Auth.dll", "Muse.Root.dll", "Muse.Core.dll"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not a PE"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep := AnalyzeDir(dir)
	if rep.PackageVersion != "" || rep.Verdict != VerdictBlocked {
		t.Fatalf("AnalyzeDir: version=%q verdict=%s", rep.PackageVersion, rep.Verdict)
	}
	for _, force := range []bool{false, true} {
		_, err := PatchUnpackedDirWithOptions(dir, PatchOptions{DryRun: true, Force: force})
		if err == nil || !strings.Contains(err.Error(), "Analyze blocked") {
			t.Fatalf("force=%v: want Analyze-blocked error, got %v", force, err)
		}
		if strings.Contains(err.Error(), "supported versions") {
			t.Fatalf("force=%v: version list must not gate anymore: %v", force, err)
		}
	}
	if IsUnpackedPatched(dir) {
		t.Fatal("garbage dir must not read patched")
	}
}

// Fixture-gated: clean DLLs in a directory with NO Muse.Root.exe (unknown
// version) must dry-run patch 58/58 — the exact case the old version list
// refused — and a real patch there must then read green via Analyze.
func TestUnknownVersionFixturePatchable(t *testing.T) {
	src := os.Getenv("MUSE_P0_FIXTURE_DIR")
	if src == "" {
		t.Skip("MUSE_P0_FIXTURE_DIR not set")
	}
	dir := t.TempDir()
	for _, tgt := range patchTargets() {
		data, err := os.ReadFile(filepath.Join(src, tgt.FileName))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tgt.FileName), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before := AnalyzeDir(dir)
	if before.PackageVersion != "" || before.Verdict != VerdictPatchable || before.Unpatched != 67 {
		t.Fatalf("before: %s", before.Summary())
	}
	rep, err := PatchUnpackedDirWithOptions(dir, PatchOptions{DryRun: true})
	if err != nil {
		t.Fatalf("unknown-version dry-run refused: %v", err)
	}
	if rep.MethodsCount != 67 || rep.AppliedCount != 67 {
		t.Fatalf("dry-run counts: %+v", rep)
	}
	if _, err := PatchUnpackedDirWithOptions(dir, PatchOptions{}); err != nil {
		t.Fatalf("unknown-version patch refused: %v", err)
	}
	after := AnalyzeDir(dir)
	if after.Verdict != VerdictPatched || after.Patched != 67 {
		t.Fatalf("after: %s", after.Summary())
	}
	if !IsUnpackedPatched(dir) {
		t.Fatal("patched unknown-version dir must read green via Analyze")
	}
	// Corrupt one gate's DLL back to clean bytes without its backup
	// sidecar agreement: green must drop even though nothing about the
	// (unknown) version changed.
	clean, err := os.ReadFile(filepath.Join(src, "Muse.Auth.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Muse.Auth.dll"), clean, 0o644); err != nil {
		t.Fatal(err)
	}
	if IsUnpackedPatched(dir) {
		t.Fatal("reverted Auth.dll must not read green")
	}
}

// Matrix emission: MUSE_MATRIX_DIRS="label=dir;label=dir" MUSE_MATRIX_OUT=path
func TestGateMatrixEmit(t *testing.T) {
	spec := os.Getenv("MUSE_MATRIX_DIRS")
	out := os.Getenv("MUSE_MATRIX_OUT")
	if spec == "" || out == "" {
		t.Skip("MUSE_MATRIX_DIRS/MUSE_MATRIX_OUT not set")
	}
	var entries []MatrixEntry
	for _, part := range strings.Split(spec, ";") {
		label, dir, ok := strings.Cut(part, "=")
		if !ok {
			t.Fatalf("bad matrix spec %q", part)
		}
		rep := AnalyzeDir(dir)
		t.Logf("%s: %s", label, rep.Summary())
		entries = append(entries, MatrixEntry{Label: label, Report: rep})
	}
	if err := os.WriteFile(out, []byte(GateMatrixMarkdown(entries)), 0o644); err != nil {
		t.Fatal(err)
	}
}
