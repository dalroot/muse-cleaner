//go:build !windows

package report

import "runtime"

func DetectWindowsVersion() string {
	return runtime.GOOS + " " + runtime.GOARCH
}
