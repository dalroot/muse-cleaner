package patcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The catalog must never suppress the region-refusal presenter again:
// no gate may target the presenter methods, in any DLL.
func TestCatalogDoesNotSuppressRegionPresenter(t *testing.T) {
	for _, tgt := range patchTargets() {
		for _, gp := range tgt.Patches {
			for _, want := range regionPresenterMethods {
				if gp.MethodName == want.name {
					t.Fatalf("%s: gate %q suppresses region presenter %s", tgt.FileName, gp.Name, want.name)
				}
			}
		}
	}
	total := 0
	for _, tgt := range patchTargets() {
		total += len(tgt.Patches)
	}
	if total != 58 {
		t.Fatalf("total gates=%d want 58", total)
	}
}

// Fixture-gated: MUSE_REA_DLLS_DIR holds the patched 6.36 DLLs copied
// read-only for REA. Their presenters carry the legacy no-op body, so
// the check must report suppressed and name the Restore+Patch remedy.
func TestPresenterSuppressedOnLegacyPatchedDLL(t *testing.T) {
	dir := os.Getenv("MUSE_REA_DLLS_DIR")
	if dir == "" {
		t.Skip("MUSE_REA_DLLS_DIR not set")
	}
	rep := CheckRegionRefusalPresenterDir(dir)
	if rep.State != PresenterSuppressed {
		t.Fatalf("state=%s detail=%s, want suppressed", rep.State, rep.Detail)
	}
	if len(rep.Suppressed) != 3 {
		t.Fatalf("suppressed=%v want all 3 presenter methods", rep.Suppressed)
	}
	if !strings.Contains(rep.Detail, "Restore, then Patch") {
		t.Fatalf("detail must name the remedy: %s", rep.Detail)
	}
	// Analyze over the same DLLs: gates read patched, but that must
	// not hide the suppressed presenter (the verdict layer combines
	// both; here we pin that the presenter check is independent).
	auth, err := os.ReadFile(filepath.Join(dir, "Muse.Auth.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if got := CheckRegionRefusalPresenterBytes(auth); got.State != PresenterSuppressed {
		t.Fatalf("bytes check state=%s", got.State)
	}
}

func TestPresenterUnknownOnGarbage(t *testing.T) {
	if rep := CheckRegionRefusalPresenterBytes([]byte("not a PE")); rep.State != PresenterUnknown {
		t.Fatalf("state=%s want unknown", rep.State)
	}
	if rep := CheckRegionRefusalPresenterDir(t.TempDir()); rep.State != PresenterUnknown {
		t.Fatalf("state=%s want unknown", rep.State)
	}
}
