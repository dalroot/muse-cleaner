//go:build !windows

package patcher

// PackageVersionOf on non-Windows: version is unknown, which the Analyze
// gate treats exactly like any other version (recorded, never gating).
// This keeps the patcher testable off Windows.
func PackageVersionOf(dir string) string { return "" }
