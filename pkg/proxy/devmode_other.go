//go:build !windows

package proxy

// IsDeveloperModeEnabled returns false on non-Windows platforms.
func IsDeveloperModeEnabled() bool { return false }
