package patcher

import (
	"path/filepath"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// PackageVersionOf reads the file version of Muse.Root.exe in dir.
// Recorded for reporting/matrix only; it never gates patching.
func PackageVersionOf(dir string) string {
	v, err := win32.FileVersion(filepath.Join(dir, "Muse.Root.exe"))
	if err != nil {
		return ""
	}
	return v
}
