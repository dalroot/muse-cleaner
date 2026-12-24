package patcher

import "testing"

func TestIsWindowsAppsPath(t *testing.T) {
	if !IsWindowsAppsPath(`C:\Program Files\WindowsApps\Facebook.Muse_7.16.0.0_x64__8xx8rvfyw5nnt`) {
		t.Fatal("store path must be detected")
	}
	if IsWindowsAppsPath(`C:\anti\muse-cleaner\work\unpacked`) {
		t.Fatal("unpacked path must not be detected as store")
	}
}

func TestPrepareWorkDirPassthrough(t *testing.T) {
	dir, copied, err := PrepareWorkDir(`C:\anti\muse-cleaner\work\unpacked`, t.TempDir())
	if err != nil || copied || dir != `C:\anti\muse-cleaner\work\unpacked` {
		t.Fatalf("passthrough: dir=%q copied=%v err=%v", dir, copied, err)
	}
}
