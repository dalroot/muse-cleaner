//go:build windows

package report

import (
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// DetectWindowsVersion reads the Windows version/build from the registry
// with zero subprocess spawning, e.g. "Windows 11 26100".
func DetectWindowsVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	buildStr, _, _ := k.GetStringValue("CurrentBuildNumber")
	buildStr = strings.TrimSpace(buildStr)
	buildNum, _ := strconv.Atoi(buildStr)
	osName := "Windows 10"
	if buildNum >= 22000 {
		osName = "Windows 11"
	}
	if buildStr != "" {
		return osName + " " + buildStr
	}
	return osName
}
