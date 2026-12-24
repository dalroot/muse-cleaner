//go:build !windows

package report

import (
	"os/exec"
	"strings"
)

// CopyToClipboard falls back on non-Windows hosts.
func CopyToClipboard(text string) error {
	cmd := exec.Command("clip")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
