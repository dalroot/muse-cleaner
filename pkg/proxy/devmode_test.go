package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRegisterLooseCopyRefusesWhenDevModeOff(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	if IsDeveloperModeEnabled() {
		t.Skip("Developer Mode is enabled on this host; skipping fail-closed off-path test")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "AppxManifest.xml"), []byte(`<Package></Package>`), 0o644)
	err := RegisterLooseCopy(dir, `C:\Program Files\WindowsApps\Fake`, "Facebook.Muse_7.17.0.0_x64__8xx8rvfyw5nnt")
	if !errors.Is(err, ErrDeveloperModeRequired) {
		t.Fatalf("expected ErrDeveloperModeRequired, got %v", err)
	}
}
