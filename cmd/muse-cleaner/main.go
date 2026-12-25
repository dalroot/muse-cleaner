package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/cleaner"
	"github.com/dalroot/muse-cleaner/pkg/doctor"
	"github.com/dalroot/muse-cleaner/pkg/envsync"
	"github.com/dalroot/muse-cleaner/pkg/patcher"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/report"
	"github.com/dalroot/muse-cleaner/pkg/verdict"
)

const Version = "0.8.6"

func main() {
	if len(os.Args) > 1 {
		if strings.EqualFold(os.Args[1], "gui") {
			// `gui autofix`: open the GUI and run AutoFix once, so the
			// internal core stays alive in the GUI process (a CLI
			// AutoFix core dies with the CLI). Used for scripted /
			// remote launch where clicking is not possible.
			auto := len(os.Args) > 2 && strings.EqualFold(os.Args[2], "autofix")
			waitMutex := len(os.Args) > 2 && strings.EqualFold(os.Args[2], "updated")
			os.Exit(runGUI(auto, waitMutex))
		}
		// GUI-subsystem builds have no console of their own; attach to the
		// parent terminal so CLI/TUI output is visible when launched from one.
		attachParentConsole()
		if strings.EqualFold(os.Args[1], "tui") {
			os.Exit(runTUI())
		}
		os.Exit(runCLI(os.Args[1], os.Args[2:]))
	}
	// No arguments: TUI when a console is attached, GUI when double-clicked
	// from Explorer (no console).
	if hasConsole() {
		os.Exit(runTUI())
	}
	os.Exit(runGUI(false, false))
}

func runCLI(cmd string, args []string) int {
	switch strings.ToLower(cmd) {
	case "version", "-v", "--version":
		fmt.Printf("muse-cleaner v%s\n", Version)
		return 0
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		probe := fs.Bool("probe", true, "probe Meta/Muse endpoints")
		allowDirect := fs.Bool("allow-direct", false, "probe endpoints directly from the real IP when no local proxy is found (leaks the real IP to Meta)")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if *allowDirect {
			fmt.Println("WARNING: --allow-direct is set; if no local proxy is found, endpoint probes will leave directly from your real IP.")
		}
		rep := doctor.Run(*probe, *allowDirect)
		fmt.Print(doctor.FormatReport(rep))
		return 0
	case "watch":
		return runWatchCommand(args)
	case "report", "troubleshoot":
		return runReportCommand(args)
	case "autofix":
		if len(args) > 0 {
			fmt.Fprintf(os.Stderr, "autofix: unknown argument %q\n", args[0])
			return 2
		}
		rep, err := runAutoFix(cliProgress, false)
		fmt.Println("\n=== AutoFix verdict ===")
		fmt.Println(renderAutoFixVerdictEN(rep))
		if err != nil {
			fmt.Println("AutoFix stopped:", err)
			return 1
		}
		if !rep.Green() {
			return 1
		}
		return 0
	case "clean":
		if len(args) > 0 && strings.EqualFold(args[0], "restore") {
			return runCleanRestore(args[1:])
		}
		fs := flag.NewFlagSet("clean", flag.ContinueOnError)
		session := fs.Bool("session", false, "also reset cookies, DIPS, and Muse auth/geo-block session files")
		deep := fs.Bool("deep", false, "full factory/account reset")
		dryRun := fs.Bool("dry-run", false, "preview files to clean without deleting")
		noBackup := fs.Bool("no-backup", false, "skip backup before session/deep clean")
		yes := fs.Bool("yes", false, "confirm session/deep clean without prompting (destroys the login session)")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		mode := cleaner.ModeCache
		if *deep {
			mode = cleaner.ModeDeep
		} else if *session {
			mode = cleaner.ModeSession
		}
		if mode != cleaner.ModeCache && !*dryRun && !*yes {
			// Session/deep clean destroys the login session; a
			// carrying session may not come back. Confirm first,
			// and name the backup/restore path before deleting.
			fmt.Println("WARNING: this closes Muse and deletes its login/session state (cookies, tokens, auth files).")
			fmt.Println("You will have to sign in again, and a session that was carrying your admission may not come back.")
			if *noBackup {
				fmt.Println("WARNING: --no-backup is set: NO restore point will be written.")
			} else {
				fmt.Println("A full backup is written first; restore it with: muse-cleaner clean restore")
			}
			fmt.Print("Type yes to continue: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if !strings.EqualFold(strings.TrimSpace(line), "yes") {
				fmt.Println("Clean cancelled; nothing was deleted.")
				return 1
			}
		}
		res, err := cleaner.SurgicalClean(cleaner.CleanOptions{Mode: mode, Backup: !*noBackup, DryRun: *dryRun})
		if err != nil {
			fmt.Fprintf(os.Stderr, "clean error: %v\n", err)
			return 1
		}
		fmt.Printf("DataDir: %s\n", res.DataDir)
		if res.BackupDir != "" {
			fmt.Printf("BackupDir: %s (restore with: muse-cleaner clean restore %q)\n", res.BackupDir, res.BackupDir)
		}
		fmt.Printf("Targets matched (%d):\n", len(res.RemovedPaths))
		for _, p := range res.RemovedPaths {
			fmt.Printf("  - %s\n", p)
		}
		if len(res.SkippedPaths) > 0 {
			fmt.Printf("Skipped (%d) — clean INCOMPLETE:\n", len(res.SkippedPaths))
			for _, p := range res.SkippedPaths {
				fmt.Printf("  ! %s\n", p)
			}
			return 1
		}
		return 0
	case "launch":
		fs := flag.NewFlagSet("launch", flag.ContinueOnError)
		proxyFlag := fs.String("proxy", "", "explicit proxy URL (e.g. socks5://127.0.0.1:10808)")
		syncEnv := fs.Bool("sync-env", true, "auto-sync Windows timezone & locale with VPN exit country before launch")
		force := fs.Bool("force", false, "install firewall rules so Muse can only reach the local proxy (admin, no TUN needed)")
		verify := fs.Bool("verify", false, "after launch, audit Muse connections and report any proxy bypass")
		dryRun := fs.Bool("dry-run", false, "print launch command & env without starting Muse")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		proxyURL := strings.TrimSpace(*proxyFlag)
		if proxyURL == "" {
			detected := proxy.DetectLocalProxies(250 * time.Millisecond)
			if len(detected) > 0 {
				proxyURL = detected[0].URL()
				fmt.Printf("Auto-selected local proxy: %s (%s)\n", proxyURL, detected[0].Label)
			} else {
				fmt.Println("No local proxy detected.")
			}
		}
		if !*dryRun {
			if err := exitGuard(proxyURL); err != nil {
				fmt.Fprintf(os.Stderr, "launch refused: %v\n", err)
				return 1
			}
			fmt.Println("[OK] Exit guard: proxied exit verified in a launched market.")
		}
		launchLocale := ""
		if !*dryRun {
			var geo *envsync.GeoProfile
			var geoErr error
			if proxyURL != "" {
				geo, geoErr = envsync.DetectExitGeo(proxyURL)
			} else {
				geo, geoErr = envsync.DetectExitGeoDirect()
			}
			if geoErr != nil || geo == nil || geo.Locale == "" {
				fmt.Fprintf(os.Stderr, "launch refused: cannot resolve exit locale for WebView2 --lang: %v\n", geoErr)
				return 1
			}
			launchLocale = geo.Locale
		}
		if *syncEnv && proxyURL != "" {
			if code := runEnvSync(proxyURL, *dryRun); code != 0 {
				// Fail-closed: launching with unsynced globalization
				// would leak the real region/language hint.
				fmt.Fprintln(os.Stderr, "launch refused: env sync failed (rolled back).")
				return 1
			}
		}
		if *force && !*dryRun {
			rules, err := proxy.ForceProxyOn("")
			if err != nil {
				fmt.Fprintf(os.Stderr, "proxy force error: %v\n", err)
				return 1
			}
			for _, r := range rules {
				fmt.Printf("[OK] Firewall rule: %s\n", r)
			}
		}
		res, err := proxy.LaunchMuse(proxy.LaunchOptions{ProxyURL: proxyURL, DryRun: *dryRun, Locale: launchLocale})
		if err != nil {
			fmt.Fprintf(os.Stderr, "launch error: %v\n", err)
			return 1
		}
		fmt.Printf("Executable: %s\n", res.Executable)
		for _, e := range res.Env {
			fmt.Printf("Env: %s\n", e)
		}
		for _, w := range res.Warnings {
			fmt.Printf("Warning: %s\n", w)
		}
		fmt.Printf("Launched: %v\n", res.Launched)
		if *verify && res.Launched {
			port := proxyPortFromURL(proxyURL)
			rep := pollAudit(port, 20*time.Second)
			if rep == nil {
				fmt.Fprintln(os.Stderr, "verify error: audit failed")
				return 1
			}
			fmt.Print(proxy.FormatVerifyReport(rep))
			if len(rep.Bypass) > 0 {
				fmt.Fprintln(os.Stderr, "BYPASS detected; closing Muse immediately.")
				closeMuseAndVerify()
				return 1
			}
		}
		return 0
	case "proxy":
		return runProxyCommand(args)
	case "env":
		return runEnvCommand(args)
	case "create-launcher":
		shortcut, err := proxy.CreateDesktopShortcut("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "create-launcher error: %v\n", err)
			return 1
		}
		fmt.Printf("[OK] Created Desktop shortcut: %s\n", shortcut)
		return 0
	case "patch":
		fs := flag.NewFlagSet("patch", flag.ContinueOnError)
		dir := fs.String("dir", `c:\anti\muse-cleaner\work\unpacked`, "unpacked Muse directory")
		dryRun := fs.Bool("dry-run", false, "preview IL patches without modifying files")
		force := fs.Bool("force", false, "legacy flag: version no longer gates patching; never overrides missing/ambiguous Analyze gates")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if !*dryRun && doctor.IsMuseRunning() {
			fmt.Println("Muse is running; closing Muse processes before patching...")
			cleaner.CloseMuseForClean()
			for i := 0; i < 20 && doctor.IsMuseRunning(); i++ {
				time.Sleep(250 * time.Millisecond)
			}
			time.Sleep(500 * time.Millisecond)
		}
		rep, err := patcher.PatchUnpackedDirWithOptions(*dir, patcher.PatchOptions{DryRun: *dryRun, Force: *force})
		if err != nil {
			fmt.Fprintf(os.Stderr, "patch error: %v\n", err)
			return 1
		}
		fmt.Printf("TargetDir: %s\n", rep.TargetDir)
		fmt.Printf("Muse version: %s (evidence version: %v; version does not gate patching, Analyze does)\n", rep.PackageVersion, rep.EvidenceVersion)
		fmt.Printf("Gates accounted: %d (applied=%d already=%d dryRun=%v)\n", rep.MethodsCount, rep.AppliedCount, rep.AlreadyCount, rep.DryRun)
		for _, f := range rep.FilesPatched {
			fmt.Printf("  [OK] %s\n", f)
		}
		if pres := patcher.CheckRegionRefusalPresenterDir(*dir); pres.State == patcher.PresenterSuppressed {
			fmt.Printf("WARNING: %s\n", pres.Detail)
			return 1
		}
		return 0
	case "restore":
		fs := flag.NewFlagSet("restore", flag.ContinueOnError)
		dir := fs.String("dir", `c:\anti\muse-cleaner\work\unpacked`, "unpacked Muse directory")
		force := fs.Bool("force", false, "restore even when backup version differs")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if doctor.IsMuseRunning() {
			fmt.Println("Muse is running; closing Muse processes before restoring...")
			cleaner.CloseMuseForClean()
		}
		restored, err := patcher.RestoreUnpackedDirForce(*dir, *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "restore error: %v\n", err)
			return 1
		}
		fmt.Printf("Restored %d file(s) from .musebak\n", len(restored))
		for _, f := range restored {
			fmt.Printf("  [OK] %s\n", f)
		}
		return 0
	case "rollback":
		return runRollback()
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		return 2
	}
}

func runCleanRestore(args []string) int {
	backupDir := ""
	if len(args) > 0 {
		backupDir = args[0]
	} else {
		backups := cleaner.ListCleanBackups()
		if len(backups) == 0 {
			fmt.Fprintln(os.Stderr, "clean restore: no cleaner backups found")
			return 1
		}
		backupDir = backups[0]
		fmt.Printf("Restoring newest backup: %s\n", backupDir)
	}
	restored, err := cleaner.RestoreCleanBackup(backupDir, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "clean restore error: %v\n", err)
		return 1
	}
	fmt.Printf("Restored %d path(s):\n", len(restored))
	for _, p := range restored {
		fmt.Printf("  [OK] %s\n", p)
	}
	return 0
}

// runRollback is the unified rollback: firewall off (Muse + WER), system
// proxy restore, user env restore, timezone/locale/GeoID restore, and a
// patch restore attempt. Each part reports independently.
type rollbackPart struct {
	Name string
	Err  error
	Note string
}

func rollbackParts() []rollbackPart {
	// Close Muse and stop any active internal proxy first so Muse never runs
	// unfenced while firewall/proxy settings are being removed.
	proxy.CloseMuse()
	betaMu.Lock()
	srv := betaServer
	betaServer = nil
	betaFenceApplied = false
	betaEnvApplied = false
	betaProxyApplied = false
	betaMu.Unlock()
	if srv != nil {
		srv.Stop()
	}
	proxy.ClearWebView2PerAppProxy()

	logRunLine("=== Rollback run, Muse Cleaner v%s ===", Version)
	var parts []rollbackPart
	addPart := func(name string, err error, note string) {
		parts = append(parts, rollbackPart{name, err, note})
		if err != nil {
			logRunLine("rollback FAIL [%s]: %v", name, err)
		} else {
			logRunLine("rollback OK [%s]: %s", name, note)
		}
	}
	fenceOK, sysProxyOK, userEnvOK := false, false, false
	if removed, err := proxy.ForceProxyOff(); err != nil {
		addPart("Firewall off", err, "")
	} else {
		fenceOK = true
		addPart("Firewall off", nil, fmt.Sprintf("%d rules removed", len(removed)))
	}
	if proxy.WERFenceActive() {
		if _, err := proxy.WERFenceOff(); err != nil {
			addPart("WER fence off", err, "")
		} else {
			addPart("WER fence off", nil, "removed")
		}
	}
	if err := proxy.RestoreWindowsSystemProxy(); err != nil {
		addPart("System proxy restore", err, "")
	} else {
		sysProxyOK = true
		addPart("System proxy restore", nil, "restored")
	}
	if err := proxy.RestoreUserProxyEnv(); err != nil {
		addPart("User proxy environment restore", err, "")
	} else {
		userEnvOK = true
		addPart("User proxy environment restore", nil, "restored")
	}
	if err := envsync.RestoreEnvSettings(); err != nil {
		addPart("Timezone/locale/GeoID restore", err, "")
	} else {
		addPart("Timezone/locale/GeoID restore", nil, "restored")
	}
	if loc, err := proxy.FindMuseInstallLocation(); err == nil {
		if restored, err := patcher.RestoreUnpackedDir(loc); err != nil {
			addPart("Patch restore", err, "")
		} else if len(restored) > 0 {
			addPart("Patch restore", nil, fmt.Sprintf("%d files restored", len(restored)))
		} else {
			addPart("Patch restore", nil, "no patch backup")
		}
	}
	if fenceOK && sysProxyOK && userEnvOK {
		clearInternalState()
	}
	return parts
}

func runRollback() int {
	code := 0
	for _, p := range rollbackParts() {
		if p.Err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] %s: %v\n", p.Name, p.Err)
			code = 1
		} else {
			fmt.Printf("[OK] %s: %s\n", p.Name, p.Note)
		}
	}
	return code
}

func proxyPortFromURL(proxyURL string) int {
	s := strings.TrimSpace(proxyURL)
	for _, prefix := range []string{"socks5h://", "socks5://", "https://", "http://"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		port := 0
		for _, ch := range s[idx+1:] {
			if ch < '0' || ch > '9' {
				break
			}
			port = port*10 + int(ch-'0')
		}
		if port > 0 {
			return port
		}
	}
	return 0
}

// pollAudit audits repeatedly until proxied connections appear or the
// deadline passes; returns the last audit.
func pollAudit(port int, timeout time.Duration) *proxy.VerifyReport {
	deadline := time.Now().Add(timeout)
	var last *proxy.VerifyReport
	for {
		rep, err := proxy.VerifyConnections(port)
		if err == nil {
			// Bypass/UDP evidence accumulates across snapshots: a
			// direct socket seen once is not erased by a later clean
			// snapshot (P1-23).
			if last != nil {
				rep.Bypass = append(rep.Bypass, last.Bypass...)
				rep.UDP = append(rep.UDP, last.UDP...)
			}
			last = rep
			if len(rep.Proxied) > 0 || len(rep.Bypass) > 0 {
				// One more snapshot after a short settle to catch stragglers.
				time.Sleep(800 * time.Millisecond)
				if rep2, err2 := proxy.VerifyConnections(port); err2 == nil {
					rep2.Bypass = append(rep2.Bypass, rep.Bypass...)
					rep2.UDP = append(rep2.UDP, rep.UDP...)
					return rep2
				}
				return rep
			}
		}
		if time.Now().After(deadline) {
			return last
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func runProxyCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy [verify | force on|off|status | wer on|off|status | restore | env on|off]")
		return 2
	}
	switch strings.ToLower(args[0]) {
	case "verify":
		fs := flag.NewFlagSet("proxy verify", flag.ContinueOnError)
		proxyFlag := fs.String("proxy", "", "explicit proxy URL (e.g. socks5://127.0.0.1:10808)")
		allowDirect := fs.Bool("allow-direct", false, "also check the direct exit from the real IP (leaks the real IP to the geo lookup)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		proxyURL := strings.TrimSpace(*proxyFlag)
		if proxyURL == "" {
			if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
				proxyURL = detected[0].URL()
				fmt.Printf("Auto-selected local proxy: %s (%s)\n", proxyURL, detected[0].Label)
			}
		}
		if *allowDirect {
			fmt.Println("WARNING: --allow-direct is set; the direct exit check will leave from your real IP.")
			if geo, err := envsync.DetectExitGeoDirect(); err == nil {
				fmt.Printf("Direct exit (no proxy): %s (%s / %s)\n", geo.IP, geo.Country, geo.CountryCode)
			} else {
				fmt.Printf("Direct exit check failed: %v\n", err)
			}
		} else {
			fmt.Println("Direct exit check skipped (pass --allow-direct to check the real-IP exit).")
		}
		if proxyURL != "" {
			if geo, err := envsync.DetectExitGeo(proxyURL); err == nil {
				fmt.Printf("Proxied exit (%s): %s (%s / %s)\n", proxyURL, geo.IP, geo.Country, geo.CountryCode)
			} else {
				fmt.Printf("Proxied exit check failed: %v\n", err)
			}
		}
		rep, err := proxy.VerifyConnections(proxyPortFromURL(proxyURL))
		if err != nil {
			fmt.Fprintf(os.Stderr, "verify error: %v\n", err)
			return 1
		}
		fmt.Print(proxy.FormatVerifyReport(rep))
		if len(rep.Bypass) > 0 {
			return 1
		}
		return 0
	case "force":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy force [on|off|status]")
			return 2
		}
		switch strings.ToLower(args[1]) {
		case "on":
			rules, err := proxy.ForceProxyOn("")
			if err != nil {
				// The elevated child has no visible console; its real error
				// must land in the shared run log so the parent (and the
				// user) can see why the fence failed instead of a bare
				// "exited with code 1".
				logRunLine("elevated proxy force on: FAIL: %v", err)
				fmt.Fprintf(os.Stderr, "proxy force error: %v\n", err)
				return 1
			}
			logRunLine("elevated proxy force on: OK: %d rules active and verified", len(rules))
			for _, r := range rules {
				fmt.Printf("[OK] Firewall rule: %s\n", r)
			}
			fmt.Println("Muse can now only reach loopback; every external request must use the local proxy. Remove with: muse-cleaner proxy force off")
			return 0
		case "off":
			removed, err := proxy.ForceProxyOff()
			if err != nil {
				logRunLine("elevated proxy force off: FAIL: %v", err)
				fmt.Fprintf(os.Stderr, "proxy force off error: %v\n", err)
				return 1
			}
			logRunLine("elevated proxy force off: OK: %d rules removed", len(removed))
			fmt.Printf("Removed %d force-proxy rule(s).\n", len(removed))
			return 0
		case "status":
			fmt.Print(proxy.ForceProxyStatus())
			return 0
		}
		fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy force [on|off|status]")
		return 2
	case "wer":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy wer [on|off|status]")
			return 2
		}
		switch strings.ToLower(args[1]) {
		case "on":
			rules, err := proxy.WERFenceOn()
			if err != nil {
				fmt.Fprintf(os.Stderr, "wer fence error: %v\n", err)
				return 1
			}
			for _, r := range rules {
				fmt.Printf("[OK] WER rule: %s\n", r)
			}
			fmt.Println("Windows Error Reporting can no longer upload crash dumps directly (all apps).")
			return 0
		case "off":
			removed, err := proxy.WERFenceOff()
			if err != nil {
				fmt.Fprintf(os.Stderr, "wer fence off error: %v\n", err)
				return 1
			}
			fmt.Printf("Removed %d WER rule(s).\n", len(removed))
			return 0
		case "status":
			if proxy.WERFenceActive() {
				fmt.Println("WER fence: ON")
			} else {
				fmt.Println("WER fence: OFF")
			}
			return 0
		}
		fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy wer [on|off|status]")
		return 2
	case "restore":
		if err := proxy.RestoreWindowsSystemProxy(); err != nil {
			fmt.Fprintf(os.Stderr, "proxy restore error: %v\n", err)
			return 1
		}
		_ = proxy.RestoreUserProxyEnv()
		fmt.Println("[OK] Windows system proxy and user proxy environment restored to their pre-cleaner state.")
		return 0
	case "env":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy env [on|off]")
			return 2
		}
		switch strings.ToLower(args[1]) {
		case "on":
			proxyURL := ""
			if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
				proxyURL = detected[0].URL()
			}
			if proxyURL == "" {
				fmt.Fprintln(os.Stderr, "proxy env error: no local proxy detected")
				return 1
			}
			if err := proxy.SetUserProxyEnv(proxyURL); err != nil {
				fmt.Fprintf(os.Stderr, "proxy env error: %v\n", err)
				return 1
			}
			fmt.Printf("[OK] User proxy environment set to %s (restart Muse to apply).\n", proxyURL)
			return 0
		case "off":
			if err := proxy.RestoreUserProxyEnv(); err != nil {
				fmt.Fprintf(os.Stderr, "proxy env error: %v\n", err)
				return 1
			}
			fmt.Println("[OK] User proxy environment restored.")
			return 0
		}
		fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy env [on|off]")
		return 2
	}
	fmt.Fprintln(os.Stderr, "Usage: muse-cleaner proxy [verify | force on|off|status | wer on|off|status | restore | env on|off]")
	return 2
}

func runEnvCommand(args []string) int {
	if len(args) == 0 || strings.ToLower(args[0]) == "sync" {
		fs := flag.NewFlagSet("env sync", flag.ContinueOnError)
		proxyFlag := fs.String("proxy", "", "explicit proxy URL")
		dryRun := fs.Bool("dry-run", false, "preview detected VPN timezone & locale without applying")
		subArgs := args
		if len(args) > 0 && strings.ToLower(args[0]) == "sync" {
			subArgs = args[1:]
		}
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		proxyURL := strings.TrimSpace(*proxyFlag)
		if proxyURL == "" {
			if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
				proxyURL = detected[0].URL()
			}
		}
		return runEnvSync(proxyURL, *dryRun)
	}
	switch strings.ToLower(args[0]) {
	case "settz": // hidden: elevated timezone helper
		if len(args) < 2 {
			return 2
		}
		tz := strings.Join(args[1:], " ")
		if err := envsync.SetWindowsTimezone(tz); err != nil {
			fmt.Fprintf(os.Stderr, "settz error: %v\n", err)
			return 1
		}
		return 0
	case "restore":
		if len(args) >= 2 {
			tz := strings.Join(args[1:], " ")
			if err := envsync.SetWindowsTimezone(tz); err != nil {
				fmt.Fprintf(os.Stderr, "restore timezone error: %v\n", err)
				return 1
			}
			fmt.Printf("Restored Windows timezone to: %s\n", tz)
			return 0
		}
		if err := envsync.RestoreEnvSettings(); err != nil {
			fmt.Fprintf(os.Stderr, "env restore error: %v\n", err)
			return 1
		}
		fmt.Println("[OK] Timezone/locale/GeoID restored from backup.")
		return 0
	}
	fmt.Fprintln(os.Stderr, "Usage: muse-cleaner env [sync --dry-run | restore [WindowsTimezone]]")
	return 2
}

func runEnvSync(proxyURL string, dryRun bool) int {
	prevTZ, _ := envsync.CurrentWindowsTimezone()
	geo, err := envsync.DetectExitGeo(proxyURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "env sync error: %v\n", err)
		return 1
	}
	fmt.Printf("Exit IP: %s (%s / %s)\n", geo.IP, geo.Country, geo.CountryCode)
	fmt.Printf("Current Windows TZ: %s\n", prevTZ)
	fmt.Printf("Target Windows TZ : %s (from %s)\n", geo.WindowsTimezone, geo.IANATimezone)
	fmt.Printf("Target Locale     : %s\n", geo.Locale)
	if geo.GeoID > 0 {
		fmt.Printf("Target GeoID      : %d\n", geo.GeoID)
	}
	if dryRun {
		fmt.Println("[DryRun] No timezone/locale changes applied.")
		return 0
	}
	if err := envsync.ApplyEnvSettings(geo); err != nil {
		fmt.Fprintf(os.Stderr, "env apply error (rolled back): %v\n", err)
		return 1
	}
	fmt.Printf("[OK] Timezone/locale/GeoID synced atomically (restore with: muse-cleaner env restore)\n")
	return 0
}

func printUsage() {
	fmt.Printf("muse-cleaner v%s — Diagnostic, Proxy Launcher & Surgical Cleaner for Muse from Meta\n\n", Version)
	fmt.Println("Usage:")
	fmt.Println("  muse-cleaner                      (TUI in console, GUI when double-clicked)")
	fmt.Println("  muse-cleaner gui                  (force GUI)")
	fmt.Println("  muse-cleaner autofix              (one-click atomic repair + launch + verify)")
	fmt.Println("  muse-cleaner doctor [--probe=true|false] [--allow-direct]")
	fmt.Println("  muse-cleaner env sync [--dry-run] [--proxy socks5://127.0.0.1:10808]")
	fmt.Println("  muse-cleaner env restore [WindowsTimezone]")
	fmt.Println("  muse-cleaner launch [--proxy socks5://127.0.0.1:10808] [--sync-env=true] [--force] [--verify] [--dry-run]")
	fmt.Println("  muse-cleaner proxy verify [--proxy socks5://127.0.0.1:10808] [--allow-direct]")
	fmt.Println("  muse-cleaner proxy force [on|off|status]   (admin; fences Muse to the local proxy, no TUN needed)")
	fmt.Println("  muse-cleaner proxy wer [on|off|status]     (admin; fence Windows Error Reporting)")
	fmt.Println("  muse-cleaner proxy restore                 (restore pre-cleaner Windows system proxy)")
	fmt.Println("  muse-cleaner create-launcher")
	fmt.Println("  muse-cleaner patch  [--dir c:\\anti\\muse-cleaner\\work\\unpacked] [--dry-run] [--force]")
	fmt.Println("  muse-cleaner restore [--dir c:\\anti\\muse-cleaner\\work\\unpacked] [--force]")
	fmt.Println("  muse-cleaner clean  [--session | --deep] [--dry-run] [--no-backup]")
	fmt.Println("  muse-cleaner clean restore [backupDir]")
	fmt.Println("  muse-cleaner rollback              (firewall off + proxy/env/TZ/locale/GeoID/patch restore)")
	fmt.Println("  muse-cleaner version")
}

// --- AutoFix core (shared by CLI, TUI, GUI) ---

// stepEvent is one AutoFix progress update. State: "run", "ok", "fail", "info".
type stepEvent struct {
	Index  int
	Total  int
	Label  string
	State  string
	Detail string
}

var autoFixSteps = []string{
	"Step 0: close Muse and verify exit",
	"Repair gate patch (atomic)",
	"Detect local proxy",
	"Doctor: Muse package and endpoints",
	"Exit guard: launched-market exit",
	"Apply system proxy and user environment (atomic)",
	"Firewall fence: Muse may only use the local proxy (atomic)",
	"Sync timezone, locale and GeoID to the proxy exit (atomic)",
	"Restart Muse with proxy environment",
	"Verify: exit and live connection audit",
}

func cliProgress(ev stepEvent) {
	switch ev.State {
	case "run":
		fmt.Printf("\n[%d/%d] %s\n", ev.Index, ev.Total, ev.Label)
	case "ok":
		fmt.Printf("  [OK] %s\n", ev.Detail)
	case "fail":
		fmt.Printf("  [FAIL] %s\n", ev.Detail)
	case "info":
		fmt.Printf("  [..] %s\n", ev.Detail)
	}
}

// runAutoFix performs the whole repair sequence atomically: any failed
// apply rolls itself back, and Muse is never launched unfenced or behind
// an unlaunched-market exit. progress receives step events (may be nil).
// runLogPath is the per-user log file carrying full, untruncated step
// results (the GUI cards truncate long error text).
func runLogPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		if exe, err := os.Executable(); err == nil {
			base = filepath.Dir(exe)
		}
	}
	return filepath.Join(base, "MuseCleaner", "last-run.log")
}

func logRunLine(format string, args ...any) {
	p := runLogPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}

// closeMuseAndVerify closes the full Muse process tree and waits until
// Muse.Root is actually gone. Returns false if it is still running after
// the timeout; callers must not change proxy/firewall/env state or launch
// anything while an unfenced Muse is alive.
func closeMuseAndVerify() bool {
	if !doctor.IsMuseRunning() {
		return true
	}
	proxy.CloseMuse()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !doctor.IsMuseRunning() {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return !doctor.IsMuseRunning()
}

// exitGuard refuses to launch Muse unless the proxied exit is verified and
// is a launched market. An empty proxy or a failed lookup is a refusal, never a
// silent pass.
func exitGuard(proxyURL string) error {
	if strings.TrimSpace(proxyURL) == "" {
		// TUN-mode VPN: no local proxy exists because the tunnel captures
		// traffic at the route level. Accept only with a tunnel adapter
		// present and a verified launched-market exit.
		if len(proxy.DetectTUNAdapters()) == 0 {
			return fmt.Errorf("no local proxy and no TUN VPN adapter; refusing to launch Muse unprotected")
		}
		geo, err := envsync.DetectExitGeoDirect()
		if err != nil {
			return fmt.Errorf("cannot verify TUN exit: %w", err)
		}
		if !envsync.IsLaunchedMarket(geo.CountryCode) {
			return fmt.Errorf("TUN exit country %s is not a launched Muse market (allowlist %s); refusing to launch Muse behind it", geo.CountryCode, envsync.AllowlistDate)
		}
		return nil
	}
	geo, err := envsync.DetectExitGeo(proxyURL)
	if err != nil {
		return fmt.Errorf("cannot verify proxied exit: %w", err)
	}
	if !envsync.IsLaunchedMarket(geo.CountryCode) {
		return fmt.Errorf("proxied exit country %s is not a launched Muse market (allowlist %s); refusing to launch Muse behind it", geo.CountryCode, envsync.AllowlistDate)
	}
	if err := envsync.ProbeMetaThroughProxy(proxyURL); err != nil {
		return err
	}
	return nil
}

// runAutoFix: allowInternal is true only from the GUI, whose process
// keeps the internal core alive. From CLI/TUI the core would die with
// the process and leave Muse pointed at a dead port behind the fence
// (P0-2), so internal mode is refused there before anything changes.
func runAutoFix(progress func(stepEvent), allowInternal bool) (verdict.Report, error) {
	if progress == nil {
		progress = func(stepEvent) {}
	}
	total := len(autoFixSteps)
	step := 0
	run := func() {
		step++
		progress(stepEvent{Index: step, Total: total, Label: autoFixSteps[step-1], State: "run"})
	}
	logRunLine("=== AutoFix run, Muse Cleaner v%s ===", Version)
	reconcileStaleInternalState()
	// Multi-section verdict: every return goes through finish so the
	// headline always carries connection/gates/environment/fence
	// evidence plus admission=unknown. Green is Report.Green() only.
	rep := verdict.New("")
	finish := func(headline string, err error) (verdict.Report, error) {
		rep.Headline = headline
		rendered := renderAutoFixVerdictEN(rep)
		logRunLine("verdict: %s", strings.ReplaceAll(rendered, "\n", " | "))
		if err != nil || !rep.Green() {
			errText := headline
			if err != nil && err.Error() != "" {
				errText = err.Error()
			}
			connMode := "local_proxy"
			if internalProxyEnabled() {
				connMode = "internal"
			} else if strings.Contains(strings.ToLower(headline), "tun") {
				connMode = "tunnel"
			}
			promptAndSubmitReport(report.ErrorReport{
				CleanerVersion: Version,
				Stage:          "autofix",
				ReasonCategory: report.ClassifyReason(errText + " " + rendered),
				ConnectionMode: connMode,
				ErrorText:      errText,
			})
		}
		return rep, err
	}
	ok := func(format string, args ...any) {
		d := fmt.Sprintf(format, args...)
		logRunLine("[%d/%d] %s OK: %s", step, total, autoFixSteps[step-1], d)
		progress(stepEvent{Index: step, Total: total, Label: autoFixSteps[step-1], State: "ok", Detail: d})
	}
	fail := func(format string, args ...any) {
		d := fmt.Sprintf(format, args...)
		logRunLine("[%d/%d] %s FAIL: %s", step, total, autoFixSteps[step-1], d)
		progress(stepEvent{Index: step, Total: total, Label: autoFixSteps[step-1], State: "fail", Detail: d})
	}
	info := func(format string, args ...any) {
		d := fmt.Sprintf(format, args...)
		logRunLine("[%d/%d] %s ..: %s", step, total, autoFixSteps[step-1], d)
		progress(stepEvent{Index: step, Total: total, Label: autoFixSteps[step-1], State: "info", Detail: d})
	}

	// Global rollback across every applied step, in reverse order. Each
	// step is already atomic on its own; this undoes earlier steps when a
	// later one fails, so AutoFix never leaves a half-applied state.
	var proxyApplied, fenceApplied, envApplied bool
	rollback := func() {
		if envApplied {
			rep.Set(verdict.KeyEnv, verdict.Unknown, "rolled back: timezone/locale/GeoID restored to pre-AutoFix values")
			if err := envsync.RestoreEnvSettings(); err != nil {
				info("rollback: timezone/locale restore failed: %v", err)
			} else {
				info("rollback: timezone/locale/GeoID restored")
			}
			envApplied = false
		}
		if fenceApplied {
			rep.Set(verdict.KeyFence, verdict.Fail, "fence removed by rollback; Muse is not left fenced")
			if _, err := proxy.ForceProxyOff(); err != nil {
				info("rollback: firewall fence removal failed: %v", err)
			} else {
				info("rollback: firewall fence removed")
			}
			fenceApplied = false
		}
		if proxyApplied {
			if err := proxy.RestoreWindowsSystemProxy(); err != nil {
				info("rollback: system proxy restore failed: %v", err)
			}
			if err := proxy.RestoreUserProxyEnv(); err != nil {
				info("rollback: user proxy env restore failed: %v", err)
			}
			info("rollback: system proxy + user env restored")
			proxyApplied = false
		}
	}

	if internalProxyEnabled() && !allowInternal {
		rep.Set(verdict.KeyConnection, verdict.Fail, "internal proxy mode requires the GUI (the core must stay alive in the GUI process)")
		return finish("NOT FIXED: internal proxy is ON; run AutoFix from the GUI (muse-cleaner gui autofix), or switch the internal proxy off to use your own VPN from the CLI.", fmt.Errorf("internal proxy mode requires GUI"))
	}

	run()
	if !closeMuseAndVerify() {
		fail("Muse is still running after close attempt; refusing to change proxy/firewall/env under a live unfenced Muse")
		return finish("NOT FIXED: Muse would not close.", fmt.Errorf("Muse still running"))
	}
	ok("Muse closed and exit verified before any state change")

	// One-click gate repair: the user never runs Restore/Patch by hand.
	// A legacy-wrong install (old patch set: wrong nullable IL,
	// suppressed presenter) is detected, restored from its verified
	// backups and re-patched 60/60 inside this step, atomically, with
	// overall rollback to the exact pre-AutoFix bytes on any failure.
	// Fail-closed: if the gates cannot reach the verified patched
	// state, Muse is not launched and nothing reads green.
	run()
	origFullName, loc, locErr := proxy.FindMusePackage()
	if locErr != nil {
		fail("Muse install location not found: %v", locErr)
		rep.Set(verdict.KeyGates, verdict.Fail, "Muse is not installed — install Muse from the Microsoft Store and run AutoFix again")
		return finish("NOT FIXED: Muse is not installed. Install it from Microsoft Store and try again.", locErr)
	}
	// Never write inside WindowsApps (Access is denied; the store owns
	// those bytes). Prepare/reuse the cleaner's own unpacked copy,
	// patch that, and register it loose so launch runs the copy.
	workRoot, wrErr := patcher.WorkRoot()
	if wrErr != nil {
		fail("work root unavailable: %v", wrErr)
		rep.Set(verdict.KeyGates, verdict.Fail, "work root unavailable; gate patch not repaired")
		return finish("NOT FIXED: work root unavailable; Muse not launched.", wrErr)
	}
	workDir, copied, prepErr := patcher.PrepareWorkDir(loc, workRoot)
	if prepErr != nil {
		fail("prepare unpacked copy failed: %v", prepErr)
		rep.Set(verdict.KeyGates, verdict.Fail, prepErr.Error())
		return finish("NOT FIXED: could not prepare unpacked copy (WindowsApps untouched); Muse not launched.", prepErr)
	}
	if copied {
		info("copied Muse out of WindowsApps to %s (hash-verified)", workDir)
	}
	ens, ensErr := patcher.EnsurePatchedDir(workDir)
	if ensErr != nil {
		fail("gate repair failed and rolled back: %v", ensErr)
		rep.Set(verdict.KeyGates, verdict.Fail, ensErr.Error())
		return finish("NOT FIXED: gate patch could not be repaired (rolled back); Muse not launched.", ensErr)
	}
	ok("gates %s: %s", ens.Action, ens.Detail)
	rep.Set(verdict.KeyGates, verdict.OK, ens.Detail)
	if !strings.EqualFold(filepath.Clean(workDir), filepath.Clean(loc)) {
		if regErr := proxy.RegisterLooseCopy(workDir, loc, origFullName); regErr != nil {
			fail("register unpacked copy failed: %v", regErr)
			if errors.Is(regErr, proxy.ErrDeveloperModeRequired) {
				rep.Set(verdict.KeyGates, verdict.Fail, "Developer Mode is OFF — Store Muse was left untouched (never removed). Enable once, run AutoFix, then you may turn it back OFF.")
				promptOpenDeveloperSettings()
				return finish("NOT FIXED: Developer Mode is OFF. Turn it ON once (you can turn it back OFF right after AutoFix). Your Store Muse install was kept safe.", regErr)
			}
			rep.Set(verdict.KeyGates, verdict.Fail, "patched copy prepared but registration failed; store build not launched")
			return finish("NOT FIXED: could not register unpacked copy; Muse not launched.", regErr)
		}
		ok("registered unpacked copy %s; launch will run the patched copy", workDir)
	}

	run()
	proxy.InvalidateDetectCache()
	tunMode := false
	internalMode := false
	proxyURL := ""
	if internalProxyEnabled() {
		// Beta internal core: isolated loopback SOCKS5, config fetched
		// encrypted, both exits probed. Failure here changes nothing on
		// the system; the user can switch it off and use their own VPN.
		url, err := ensureInternalProxy()
		if err != nil {
			fail("internal proxy unavailable: %v", err)
			rep.Set(verdict.KeyConnection, verdict.Fail, "internal proxy unavailable")
			return finish("NOT FIXED: internal proxy unavailable; switch it off to use your own VPN.", fmt.Errorf("internal proxy: %w", err))
		}
		proxyURL = url
		internalMode = true
		ok("internal proxy %s (isolated core, per-process only)", proxyURL)
	}
	detected := proxy.DetectLocalProxies(250 * time.Millisecond)
	if proxyURL != "" {
		// Internal core chosen; skip local detection/TUN branches.
	} else if tuns := proxy.DetectTUNAdapters(); len(tuns) > 0 {
		// Respect an active tunnel VPN (Proton/Windscribe/Nord/
		// WireGuard/OpenVPN/sing-box TUN...): if its exit already
		// verifies in a launched market, use TUN mode and touch
		// neither system proxy, env nor routes. Otherwise fall back
		// to the detected local proxy (V2Ray-family clients).
		if geo, err := envsync.DetectExitGeoDirect(); err == nil && envsync.IsLaunchedMarket(geo.CountryCode) {
			tunMode = true
			ok("active tunnel %s respected; exit %s (%s) verified, system proxy/routes untouched", tuns[0].Name, geo.IP, geo.CountryCode)
			if dead := proxy.DetectDeadSystemEnvProxy(); dead != "" {
				info("warning: Windows environment still has %s; TUN VPNs like Windscribe may disconnect unless that env var is cleared or its proxy is running", dead)
			}
		} else if len(detected) == 0 {
			fail("tunnel %s present but its exit is not a verified launched market and no local proxy was found", tuns[0].Name)
			rep.Set(verdict.KeyConnection, verdict.Fail, "tunnel exit not in a launched market; no local proxy")
			return finish("NOT FIXED: tunnel exit is not a launched Muse market; change the VPN server country first.", fmt.Errorf("unlaunched tunnel exit"))
		} else {
			info("tunnel %s present but exit not verified launched; using detected local proxy instead", tuns[0].Name)
			proxyURL = detected[0].URL()
			ok("proxy %s (%s, via %s)", proxyURL, detected[0].Label, detected[0].Source)
		}
	} else if len(detected) == 0 {
		if tuns := proxy.DetectTUNAdapters(); len(tuns) > 0 {
			tunMode = true
			ok("no local proxy; TUN VPN adapter %s detected (route-level capture)", tuns[0].Name)
		} else {
			fail("no working local proxy from any client and no TUN VPN adapter; start your VPN/proxy client and run AutoFix again")
			rep.Set(verdict.KeyConnection, verdict.Fail, "no working local proxy and no TUN VPN adapter")
			return finish("NOT FIXED: no VPN/proxy detected.", fmt.Errorf("no vpn/proxy"))
		}
	} else {
		proxyURL = detected[0].URL()
		ok("proxy %s (%s, via %s)", proxyURL, detected[0].Label, detected[0].Source)
	}

	run()
	docRep := doctor.RunWithProxy(true, false, proxyURL)
	if docRep.Package.PackageFullName == "" {
		fail("Muse package not found; install Muse first")
		return finish("NOT FIXED: Muse package missing.", fmt.Errorf("Muse package missing"))
	}
	ok("package %s (Status %s)", docRep.Package.PackageFullName, docRep.Package.Status)
	for _, ep := range docRep.EndpointResults {
		switch {
		case ep.Class == "skipped":
			info("%s -> skipped (%s)", ep.URL, ep.Note)
		case ep.Error != "":
			fail("%s -> %s", ep.URL, ep.Error)
		case ep.Class == "fail":
			fail("%s -> HTTP %d %s", ep.URL, ep.StatusCode, ep.Note)
		case ep.Class == "flagged":
			info("%s -> HTTP %d %s", ep.URL, ep.StatusCode, ep.Note)
		default:
			ok("%s -> HTTP %d", ep.URL, ep.StatusCode)
		}
	}
	if docRep.FunnelState != "" {
		info("VM lease funnel: %s", docRep.FunnelState)
	}

	run()
	var geo *envsync.GeoProfile
	var err error
	if tunMode {
		geo, err = envsync.DetectExitGeoDirect()
	} else {
		geo, err = envsync.DetectExitGeo(proxyURL)
	}
	if err != nil {
		fail("proxied exit lookup failed: %v", err)
		rep.Set(verdict.KeyConnection, verdict.Fail, "proxied exit could not be verified")
		return finish("NOT FIXED: cannot verify proxied exit; Muse not launched.", fmt.Errorf("exit lookup: %w", err))
	}
	if !envsync.IsLaunchedMarket(geo.CountryCode) {
		fail("exit country %s is not a launched Muse market (allowlist %s); refusing to launch Muse behind it", geo.CountryCode, envsync.AllowlistDate)
		rep.Set(verdict.KeyConnection, verdict.Fail, fmt.Sprintf("exit country %s is not a launched Muse market", geo.CountryCode))
		return finish("NOT FIXED: VPN exit is not a launched Muse market; change the VPN server country first.", fmt.Errorf("unlaunched exit %s", geo.CountryCode))
	}
	if !tunMode {
		if err := envsync.ProbeMetaThroughProxy(proxyURL); err != nil {
			fail("split-tunnel check failed: %v", err)
			rep.Set(verdict.KeyConnection, verdict.Fail, "Meta unreachable through the proxy (split tunnel)")
			return finish("NOT FIXED: Meta unreachable through the proxy; Muse not launched.", err)
		}
	}
	ok("exit %s (%s / %s, source %s, consensus %v); Meta reachable through the proxy", geo.IP, geo.Country, geo.CountryCode, geo.Source, geo.Consensus)
	// Provisional: exit verified, live audit still pending. Only the
	// audit at the end may turn connection OK.
	rep.Set(verdict.KeyConnection, verdict.Unknown, fmt.Sprintf("exit %s (%s) verified in a launched market; live connection audit pending", geo.IP, geo.CountryCode))

	run()
	if tunMode {
		ok("TUN mode: system proxy left untouched (tunnel captures traffic)")
	} else if internalMode {
		ok("internal proxy mode: system proxy and user env left untouched (per-process isolation)")
	} else {
		// Per-process isolation for external VPN proxies too: never touch
		// Windows System Proxy or persistent HKCU\Environment so turning off
		// or switching VPNs can never cut off the rest of the system.
		ok("external proxy mode: system proxy and user env left untouched (per-process isolation)")
	}

	run()
	if tunMode {
		// If a previous local-proxy run installed MuseCleaner firewall rules,
		// remove them now so Muse can actually reach the TUN adapter instead
		// of being blocked or forced into a stale local proxy port.
		if proxy.ForceProxyActive() {
			removed, offErr := proxy.ForceProxyOff()
			if offErr != nil {
				fail("stale firewall fence could not be removed for TUN mode: %v", offErr)
				rep.Set(verdict.KeyFence, verdict.Fail, "stale local-proxy firewall fence could not be removed for TUN mode")
				return finish("NOT FIXED: could not remove old firewall fence for TUN mode; Muse not launched.", offErr)
			}
			clearInternalFenceFlag()
			ok("TUN mode: cleared %d stale local-proxy firewall rule(s) (tunnel captures traffic)", len(removed))
		} else {
			ok("TUN mode: firewall fence not needed (tunnel captures traffic)")
		}
		rep.Set(verdict.KeyFence, verdict.NotApplicable, "TUN mode: tunnel captures traffic at the route level; no local proxy port to fence to")
	}
	rules, err := func() ([]string, error) {
		if tunMode {
			return nil, nil
		}
		return proxy.ForceProxyOn("")
	}()
	if err != nil {
		fail("firewall fence failed and rolled back: %v", err)
		rep.Set(verdict.KeyFence, verdict.Fail, "firewall fence could not be applied")
		rollback()
		return finish("NOT FIXED: firewall fence failed; Muse NOT launched unfenced.", err)
	}
	if !tunMode {
		fenceApplied = true
		markInternalProxyState(fenceApplied, envApplied, proxyApplied)
	}
	if !tunMode {
		if err := proxy.VerifyForceProxy(""); err != nil {
			fail("fence verification failed: %v", err)
			rep.Set(verdict.KeyFence, verdict.Fail, "firewall fence verification failed")
			rollback()
			return finish("NOT FIXED: fence verification failed; Muse NOT launched unfenced.", err)
		}
		ok("%d firewall rules active and verified (IPv4+IPv6, TCP+UDP)", len(rules))
		rep.Set(verdict.KeyFence, verdict.OK, fmt.Sprintf("%d firewall rules active and verified (IPv4+IPv6, TCP+UDP)", len(rules)))
	}

	run()
	if err := envsync.ApplyEnvSettings(geo); err != nil {
		fail("env sync failed and rolled back: %v", err)
		rep.Set(verdict.KeyEnv, verdict.Fail, "timezone/locale/GeoID sync failed and rolled back")
		rollback()
		return finish("NOT FIXED: timezone/locale sync failed (rolled back).", err)
	}
	envApplied = true
	markInternalProxyState(fenceApplied, envApplied, proxyApplied)
	ok("timezone -> %s, locale -> %s, GeoID -> %d", geo.WindowsTimezone, geo.Locale, geo.GeoID)
	rep.Set(verdict.KeyEnv, verdict.OK, fmt.Sprintf("timezone %s, locale %s, GeoID %d (read-back verified)", geo.WindowsTimezone, geo.Locale, geo.GeoID))

	run()
	if !closeMuseAndVerify() {
		fail("Muse reappeared and would not close before relaunch")
		rollback()
		return finish("NOT FIXED: Muse would not close for relaunch.", fmt.Errorf("Muse still running"))
	}
	ok("Muse closed (full process tree, exit verified)")
	res, err := proxy.LaunchMuse(proxy.LaunchOptions{ProxyURL: proxyURL, PerProcess: !tunMode, NoProxy: tunMode, Locale: geo.Locale})
	if err != nil {
		fail("launch: %v", err)
		rollback()
		return finish("NOT FIXED: launch failed.", err)
	}
	markInternalProxyPolicy(true)
	for _, w := range res.Warnings {
		info("warn: %s", w)
	}
	ok("Muse launched")

	run()
	// Re-guard the exit after launch (P1-23): a rotated/unlaunched
	// exit or a failed lookup is a failure, not a silent pass.
	{
		var geo2 *envsync.GeoProfile
		var geoErr error
		if tunMode {
			geo2, geoErr = envsync.DetectExitGeoDirect()
		} else {
			geo2, geoErr = envsync.DetectExitGeo(proxyURL)
		}
		if geoErr != nil {
			fail("post-launch exit re-check failed: %v; closing Muse", geoErr)
			rep.Set(verdict.KeyConnection, verdict.Fail, "post-launch exit could not be re-verified")
			closeMuseAndVerify()
			rollback()
			return finish("NOT FIXED: exit changed or became unverifiable after launch; Muse closed.", geoErr)
		}
		if !envsync.IsLaunchedMarket(geo2.CountryCode) {
			fail("post-launch exit country %s is not a launched market; closing Muse", geo2.CountryCode)
			rep.Set(verdict.KeyConnection, verdict.Fail, fmt.Sprintf("post-launch exit country %s is not a launched Muse market", geo2.CountryCode))
			closeMuseAndVerify()
			rollback()
			return finish("NOT FIXED: exit rotated to an unlaunched market after launch; Muse closed.", fmt.Errorf("unlaunched exit %s", geo2.CountryCode))
		}
		ok("exit re-verified %s (%s / %s)", geo2.IP, geo2.Country, geo2.CountryCode)
	}
	audit := pollAudit(proxyPortFromURL(proxyURL), 20*time.Second)
	if audit == nil {
		fail("connection audit failed; closing Muse rather than leaving it unverified")
		rep.Set(verdict.KeyConnection, verdict.Fail, "live connection audit failed")
		closeMuseAndVerify()
		rollback()
		return finish("NOT FIXED: audit failed; Muse closed.", fmt.Errorf("audit failed"))
	}
	for _, line := range strings.Split(strings.TrimSpace(proxy.FormatVerifyReport(audit)), "\n") {
		info("%s", line)
	}
	// Gates section: Analyze, not a known version, and not connection
	// evidence alone. A Muse update that dropped the patch (or whose
	// gates no longer match) must not read green. The region-refusal
	// presenter is part of this section: a legacy-suppressed presenter
	// is a hidden dead end, so it blocks green with its exact remedy.
	if loc, err := proxy.FindMuseInstallLocation(); err == nil {
		dirRep := patcher.AnalyzeDir(loc)
		pres := patcher.CheckRegionRefusalPresenterDir(loc)
		info("patch state: %s; presenter: %s", dirRep.Summary(), pres.State)
		switch {
		case pres.State == patcher.PresenterSuppressed:
			rep.Set(verdict.KeyGates, verdict.Fail, dirRep.Summary()+"; "+pres.Detail)
		case dirRep.Verdict != patcher.VerdictPatched:
			rep.Set(verdict.KeyGates, verdict.Fail, dirRep.Summary()+"; AutoFix gate repair did not reach patched state")
		case pres.State != patcher.PresenterPresent:
			// Unknown presenter (renamed in a future build) is a
			// warning, not a lock (P1-5).
			rep.Set(verdict.KeyGates, verdict.OK, dirRep.Summary()+"; presenter unknown (warning): "+pres.Detail)
		default:
			rep.Set(verdict.KeyGates, verdict.OK, dirRep.Summary()+"; "+pres.Detail)
		}
	} else {
		rep.Set(verdict.KeyGates, verdict.Unknown, "install location not found; gate patch state not measured")
	}

	// Connection section from the live audit.
	noConns := len(audit.Proxied) == 0 && len(audit.Bypass) == 0
	switch {
	case len(audit.Bypass) > 0 && !tunMode:
		rep.Set(verdict.KeyConnection, verdict.Fail, fmt.Sprintf("%d direct connection(s) bypass the proxy", len(audit.Bypass)))
		fail("%d bypass connection(s) detected; closing Muse immediately", len(audit.Bypass))
		closeMuseAndVerify()
		rollback()
		return finish("NOT FIXED: direct connections remain; Muse closed. See the BYPASS lines above.", fmt.Errorf("bypass connections remain"))
	case len(audit.DirectUDP()) > 0 && !tunMode:
		rep.Set(verdict.KeyConnection, verdict.Fail, fmt.Sprintf("%d direct UDP socket(s) not bound to loopback", len(audit.DirectUDP())))
		fail("%d direct UDP socket(s) detected; closing Muse immediately", len(audit.DirectUDP()))
		closeMuseAndVerify()
		rollback()
		return finish("NOT FIXED: direct UDP sockets remain; Muse closed. See the UDP lines above.", fmt.Errorf("direct UDP sockets remain"))
	case tunMode && len(audit.Bypass) > 0:
		rep.Set(verdict.KeyConnection, verdict.OK, "TUN mode: traffic leaves through the tunnel adapter, exit verified in a launched market; direct sockets are expected")
	case len(audit.Proxied) > 0:
		rep.Set(verdict.KeyConnection, verdict.OK, fmt.Sprintf("%d proxied connection(s), no direct path (TCP v4+v6 + UDP snapshot)", len(audit.Proxied)))
	default:
		rep.Set(verdict.KeyConnection, verdict.Unknown, "no Muse connections seen yet; use Muse for a few seconds, then run Verify")
	}

	// Green only when every measurable section passes; admission is
	// shown unknown either way (the server decides it).
	switch {
	case rep.Green() && tunMode:
		return finish(headlineAllGoodTUN, nil)
	case rep.Green():
		return finish(headlineAllGood, nil)
	case noConns:
		return finish(headlineNoConns, nil)
	default:
		return finish(headlinePartial, nil)
	}
}

// statusLine builds the one-line status shared by TUI/GUI headers.
func statusLine() (proxyStr, forceStr, claudeStr string) {
	proxyStr = "not found (start your VPN/proxy client first)"
	if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
		proxyStr = fmt.Sprintf("%s (%s)", detected[0].URL(), detected[0].Label)
	}
	forceStr = "OFF"
	if proxy.ForceProxyActive() {
		forceStr = "ON"
	}
	claudeStr = "not running"
	if doctor.IsMuseRunning() {
		claudeStr = "running"
	}
	return proxyStr, forceStr, claudeStr
}
