package patcher

import (
	"os"
	"path/filepath"
	"testing"
)

// MUSE_ENSURE_FIXTURE_DIR: a copy of a legacy-wrong install (DLLs +
// .musebak + sidecars). EnsurePatchedDir must repair it in one call to
// 60/60 patched with presenter intact, and be a no-op the second time.
func TestEnsureRepairsLegacyInstall(t *testing.T) {
	src := os.Getenv("MUSE_ENSURE_FIXTURE_DIR")
	if src == "" {
		t.Skip("MUSE_ENSURE_FIXTURE_DIR not set")
	}
	work := t.TempDir()
	for _, tgt := range patchTargets() {
		for _, suffix := range []string{"", ".musebak", ".musebak.json"} {
			data, err := os.ReadFile(filepath.Join(src, tgt.FileName+suffix))
			if err != nil {
				if suffix != "" && os.IsNotExist(err) {
					continue
				}
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(work, tgt.FileName+suffix), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	rep, err := EnsurePatchedDir(work)
	if err != nil {
		t.Fatalf("ensure legacy: %v", err)
	}
	t.Logf("action=%s detail=%s", rep.Action, rep.Detail)
	if rep.After.Verdict != VerdictPatched || rep.After.Patched != rep.After.Total {
		t.Fatalf("after not fully patched: %s", rep.After.Summary())
	}
	if rep.Presenter.State != PresenterPresent {
		t.Fatalf("presenter %s: %s", rep.Presenter.State, rep.Presenter.Detail)
	}
	rep2, err := EnsurePatchedDir(work)
	if err != nil {
		t.Fatalf("ensure again: %v", err)
	}
	if rep2.Action != "already-patched" {
		t.Fatalf("second ensure action=%s want already-patched", rep2.Action)
	}
}

// Blocked install without verified backups must fail closed and leave
// every byte untouched.
func TestEnsureBlockedWithoutBackupsFailsClosed(t *testing.T) {
	work := t.TempDir()
	for _, tgt := range patchTargets() {
		if err := os.WriteFile(filepath.Join(work, tgt.FileName), []byte("not a dll"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := EnsurePatchedDir(work); err == nil {
		t.Fatal("expected fail-closed error")
	}
	for _, tgt := range patchTargets() {
		data, err := os.ReadFile(filepath.Join(work, tgt.FileName))
		if err != nil || string(data) != "not a dll" {
			t.Fatalf("%s touched: %q %v", tgt.FileName, data, err)
		}
	}
}
