package cleaner

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiscoverMusePackageDataPathsIncludesSideloaded(t *testing.T) {
	root := t.TempDir()
	storeDir := filepath.Join(root, "Facebook.Muse_8xx8rvfyw5nnt")
	devDir := filepath.Join(root, "MuseCleaner.Muse_e6btwy99drm8y")
	otherDir := filepath.Join(root, "Microsoft.WindowsTerminal_8wekyb3d8bbwe")
	for _, d := range []string{storeDir, devDir, otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	older := time.Now().Add(-2 * time.Hour)
	newer := time.Now().Add(-1 * time.Minute)
	_ = os.Chtimes(storeDir, older, older)
	_ = os.Chtimes(devDir, newer, newer)

	got := discoverMusePackageDataPaths(root)
	if len(got) != 2 {
		t.Fatalf("got %d paths (%v), want 2", len(got), got)
	}
	if got[0] != devDir || got[1] != storeDir {
		t.Fatalf("order = %v, want newest (%s) before older (%s)", got, devDir, storeDir)
	}
}
