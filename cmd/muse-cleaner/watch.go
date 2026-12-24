package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dalroot/muse-cleaner/pkg/doctor"
	"github.com/dalroot/muse-cleaner/pkg/patcher"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
)

// Auto re-patch after a Muse update. Every Muse update replaces the DLLs
// and silently drops the gate patch; the user finds out by being locked
// out. `watch once` checks the installed unpacked dir and re-applies the
// patch when it is missing (never while Muse is running — it logs and
// waits for the next tick instead of killing the user's session).
// `watch install` registers a per-user scheduled task every 15 minutes;
// `watch uninstall` removes it. No admin rights needed.
const watchTaskName = "MuseCleaner-RepatchWatch"

func runWatchCommand(args []string) int {
	action := "once"
	if len(args) > 0 {
		action = strings.ToLower(args[0])
	}
	switch action {
	case "once":
		return watchOnce()
	case "install":
		exe, err := os.Executable()
		if err != nil {
			fmt.Println("watch install failed:", err)
			return 1
		}
		cmd := exec.Command("schtasks", "/Create", "/TN", watchTaskName,
			"/TR", fmt.Sprintf(`"%s" watch once`, exe),
			"/SC", "MINUTE", "/MO", "15", "/F")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.CombinedOutput()
		fmt.Print(string(out))
		if err != nil {
			return 1
		}
		fmt.Println("Re-patch watch installed: checks every 15 minutes, re-applies the gate patch after a Muse update.")
		return 0
	case "uninstall":
		cmd := exec.Command("schtasks", "/Delete", "/TN", watchTaskName, "/F")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.CombinedOutput()
		fmt.Print(string(out))
		if err != nil {
			return 1
		}
		return 0
	case "status":
		cmd := exec.Command("schtasks", "/Query", "/TN", watchTaskName)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.CombinedOutput()
		fmt.Print(string(out))
		if err != nil {
			fmt.Println("Re-patch watch is not installed. Run: muse-cleaner watch install")
			return 1
		}
		return 0
	default:
		fmt.Println("usage: muse-cleaner watch [once|install|uninstall|status]")
		return 2
	}
}

func watchOnce() int {
	loc, err := proxy.FindMuseInstallLocation()
	if err != nil || loc == "" {
		logRunLine("watch: Muse install location not found (%v)", err)
		fmt.Println("watch: Muse install location not found")
		return 1
	}
	// The gate is Analyze, not the version list: after a Muse update the
	// new build is re-patched when every gate uniquely matches, and left
	// strictly alone (fail-closed) when any gate is missing/ambiguous.
	dirRep := patcher.AnalyzeDir(loc)
	switch dirRep.Verdict {
	case patcher.VerdictPatched:
		fmt.Println("watch: patch intact at", filepath.Clean(loc), "-", dirRep.Summary())
		return 0
	case patcher.VerdictBlocked:
		logRunLine("watch: Analyze blocked re-patch after Muse update (%s): %s", dirRep.Summary(), dirRep.BlockedDetail())
		fmt.Println("watch: gate patch cannot be applied to this Muse build; not touching it -", dirRep.Summary())
		return 1
	}
	if doctor.IsMuseRunning() {
		logRunLine("watch: patch missing (Muse updated?) but Muse is running; will re-patch on a later tick")
		fmt.Println("watch: patch missing but Muse is running; not touching a live session, will retry")
		return 0
	}
	rep, err := patcher.PatchUnpackedDir(loc, false)
	if err != nil {
		logRunLine("watch: re-patch FAILED: %v", err)
		fmt.Println("watch: re-patch failed:", err)
		return 1
	}
	logRunLine("watch: re-patched %d methods after Muse update (Muse v%s)", rep.MethodsCount, rep.PackageVersion)
	fmt.Printf("watch: re-patched %d methods (Muse v%s)\n", rep.MethodsCount, rep.PackageVersion)
	return 0
}
