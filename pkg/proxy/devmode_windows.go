//go:build windows

package proxy

import "golang.org/x/sys/windows/registry"

// IsDeveloperModeEnabled reports whether Windows Developer Mode
// (AllowDevelopmentWithoutDevLicense == 1) is enabled. Fail-closed: any
// missing key, read error, or non-1 value returns false so Store Muse
// registration is never removed when loose registration would fail.
func IsDeveloperModeEnabled() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AllowDevelopmentWithoutDevLicense")
	return err == nil && v == 1
}
