package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// DetectedProxy describes an active local proxy endpoint, from any client.
type DetectedProxy struct {
	Host    string
	Port    int
	Scheme  string
	Label   string
	Source  string // environment / Windows system proxy / WinHTTP / listener
	Process string // owning process for listener-detected proxies
}

// URL returns the normalized proxy URL (e.g., socks5://127.0.0.1:10808).
func (p DetectedProxy) URL() string {
	return fmt.Sprintf("%s://%s:%d", p.Scheme, p.Host, p.Port)
}

// SanitizeWebView2Proxy normalizes proxy URLs for Chromium/WebView2
// (e.g., converting socks5h:// to socks5:// so WebView2 accepts it).
func SanitizeWebView2Proxy(proxyURL string) string {
	trimmed := strings.TrimSpace(proxyURL)
	if strings.HasPrefix(trimmed, "socks5h://") {
		return "socks5://" + strings.TrimPrefix(trimmed, "socks5h://")
	}
	return trimmed
}

// BuildWebView2Args returns the WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS value
// for a proxy URL. Kept for compatibility; Muse.Core strips these overrides,
// so LaunchMuse no longer injects them (the system proxy is the real lever).
func BuildWebView2Args(proxyURL string) string {
	sanitized := SanitizeWebView2Proxy(proxyURL)
	if sanitized == "" {
		return ""
	}
	return fmt.Sprintf("--proxy-server=%s", sanitized)
}

// BuildWebView2ArgsWithLang is BuildWebView2Args plus --lang=<locale>;
// see webview2_args.go. Invalid language tags are an error, never
// silently dropped (fail-closed: a wrong-language WebView2 is exactly
// the region leak this closes).

// --- Package discovery (registry, re-scanned every call) ---

// FindMusePackage returns the Muse package full name and install location
// from the AppModel Repository registry key (no PowerShell).
//
// Deliberately NOT cached: a Muse update registers a new versioned package
// root, and a long-running GUI/watch process holding the old location would
// patch (or report on) a stale directory forever. Every call re-scans,
// prefers roots that still contain Muse.Root.exe, and among those picks
// the highest package version (old and new entries can coexist mid-update).
func FindMusePackage() (fullName, installLoc string, err error) {
	const repoKey = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`
	k, err := win32.OpenKey(win32.HKCU, repoKey, false)
	if err != nil {
		return "", "", fmt.Errorf("AppModel repository not readable: %w", err)
	}
	defer k.Close()
	bestName, bestLoc := "", ""
	for _, sub := range k.Subkeys() {
		if !strings.HasPrefix(sub, "Facebook.Muse_") && !strings.HasPrefix(sub, DevPackageName+"_") {
			continue
		}
		sk, err := win32.OpenKey(win32.HKCU, repoKey+`\`+sub, false)
		if err != nil {
			continue
		}
		root, ok := sk.ReadString("PackageRootFolder")
		sk.Close()
		if !ok || root == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, "Muse.Root.exe")); err != nil {
			continue // stale entry from before an update/uninstall
		}
		if bestName == "" || comparePackageVersion(sub, bestName) > 0 {
			bestName, bestLoc = sub, root
		}
	}
	if bestName == "" {
		return "", "", fmt.Errorf("Facebook.Muse package is not installed")
	}
	return bestName, bestLoc, nil
}

// comparePackageVersion compares the version field of two MSIX package full
// names (Facebook.Muse_<version>_<arch>__<publisher>) numerically.
func comparePackageVersion(a, b string) int {
	va, vb := packageVersionField(a), packageVersionField(b)
	pa, pb := strings.Split(va, "."), strings.Split(vb, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		na, nb := 0, 0
		if i < len(pa) {
			fmt.Sscanf(pa[i], "%d", &na)
		}
		if i < len(pb) {
			fmt.Sscanf(pb[i], "%d", &nb)
		}
		if na != nb {
			if na > nb {
				return 1
			}
			return -1
		}
	}
	return 0
}

func packageVersionField(fullName string) string {
	parts := strings.Split(fullName, "_")
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

// FindMuseInstallLocation returns the Muse install directory.
func FindMuseInstallLocation() (string, error) {
	_, loc, err := FindMusePackage()
	return loc, err
}

// MusePackageFamily returns the registered package family name
// (Store Facebook.Muse_... or loose MuseCleaner.Muse_...), derived
// from the package full name: Name_Version_Arch_Resource_Publisher.
func MusePackageFamily() (string, error) {
	full, _, err := FindMusePackage()
	if err != nil {
		return "", err
	}
	parts := strings.Split(full, "_")
	if len(parts) < 5 {
		return "", fmt.Errorf("unexpected package full name %q", full)
	}
	return parts[0] + "_" + parts[len(parts)-1], nil
}

// appsFolderID is the activation ID for the registered Muse package.
func appsFolderID() string {
	if fam, err := MusePackageFamily(); err == nil {
		return `shell:AppsFolder\` + fam + `!App`
	}
	return `shell:AppsFolder\Facebook.Muse_8xx8rvfyw5nnt!App`
}

// WebView2RuntimeExes returns every installed WebView2 runtime executable
// (all side-by-side versions, not only the newest).
func WebView2RuntimeExes() []string {
	var out []string
	for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
		if base == "" {
			continue
		}
		pattern := filepath.Join(base, "Microsoft", "EdgeWebView", "Application", "*", "msedgewebview2.exe")
		if matches, err := filepath.Glob(pattern); err == nil {
			out = append(out, matches...)
		}
	}
	sort.Strings(out)
	return out
}

// WebView2Version reads the Evergreen runtime version from the registry.
func WebView2Version() (bool, string) {
	keys := []struct {
		root uintptr
		path string
	}{
		{win32.HKLM, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`},
		{win32.HKLM, `SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`},
		{win32.HKCU, `Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`},
	}
	for _, kk := range keys {
		if v, ok := win32.ReadRegString(kk.root, kk.path, "pv"); ok && v != "" {
			return true, v
		}
	}
	if exes := WebView2RuntimeExes(); len(exes) > 0 {
		return true, "installed (directory)"
	}
	return false, ""
}

// --- Launch ---

// LaunchOptions configures how Muse is started.
type LaunchOptions struct {
	ProxyURL        string
	InstallLocation string
	DryRun          bool
	// PerProcess launches Muse with proxy environment variables injected ONLY
	// during Muse's activation window (and via per-app WebView2 policy),
	// without modifying Windows system proxy (HKCU\...\Internet Settings)
	// or leaving persistent HKCU\Environment proxy variables behind.
	PerProcess bool
	// NoProxy is used for TUN-mode VPNs (Windscribe, Proton, WireGuard...):
	// it configures per-app WebView2 --no-proxy-server and temporary
	// NO_PROXY=* during activation so Muse routes directly through the
	// tunnel adapter even if Windows still has a stale system/HKLM proxy.
	NoProxy bool
	// Locale, when set, is passed to WebView2 as --lang=<locale> via the
	// per-app policy (and the per-process env override), matching the
	// synced globalization state.
	Locale string
}

// LaunchResult reports what was executed (or would be executed in DryRun).
type LaunchResult struct {
	Executable string
	Args       []string
	Env        []string
	Launched   bool
	Warnings   []string
}

// proxyEnvPairs builds the proxy environment injected into Muse. The
// WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS override is deliberately absent:
// Muse.Core strips it (REA-verified); the system proxy routes WebView2.
func proxyEnvPairs(proxyURL string) []string {
	if proxyURL == "" {
		return nil
	}
	return []string{
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"all_proxy=" + proxyURL,
		"NO_PROXY=localhost,127.0.0.1,::1",
		"no_proxy=localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY=1",
	}
}

// LaunchMuse starts Muse.Root.exe with proxy environment variables.
//
// When opts.PerProcess is true (internal proxy mode), Windows system proxy
// (HKCU\...\Internet Settings) and HKCU\Environment are NEVER touched, and
// Muse.Root.exe is launched directly so it inherits the per-process proxy
// environment and WebView2 proxy arguments.
//
// When opts.PerProcess is false (external VPN mode), system proxy + user env
// are applied atomically first and activation tries AppsFolder first with
// direct Muse.Root.exe as fallback.
const webView2PolicyKey = `SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments`

// SetWebView2PerAppProxy configures Microsoft's official per-executable
// WebView2 policy for Muse.Root.exe ONLY. Unlike WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS,
// Muse.Core cannot strip this key because the EdgeWebView2 runtime reads it
// directly from the registry. No other browser or app is affected.
func SetWebView2PerAppProxy(proxyURL string) error {
	return SetWebView2PerAppArgs(proxyURL, "")
}

// ClearWebView2PerAppProxy removes the per-executable WebView2 proxy policy
// for Muse.Root.exe.
func ClearWebView2PerAppProxy() {
	if k, err := win32.OpenKey(win32.HKCU, webView2PolicyKey, true); err == nil {
		_ = k.DeleteValue("Muse.Root.exe")
		k.Close()
	}
}

func LaunchMuse(opts LaunchOptions) (*LaunchResult, error) {
	installLoc := strings.TrimSpace(opts.InstallLocation)
	if installLoc == "" {
		var err error
		installLoc, err = FindMuseInstallLocation()
		if err != nil {
			return nil, err
		}
	}
	exePath := filepath.Join(installLoc, "Muse.Root.exe")
	if _, err := os.Stat(exePath); err != nil {
		return nil, fmt.Errorf("Muse.Root.exe not found at %s: %w", exePath, err)
	}
	if err := ValidateWebView2Lang(opts.Locale); err != nil {
		return nil, err
	}
	injectedEnv := proxyEnvPairs(opts.ProxyURL)
	res := &LaunchResult{Executable: exePath, Env: injectedEnv}
	if opts.DryRun {
		return res, nil
	}
	if opts.PerProcess || opts.NoProxy {
		// Apply official per-app WebView2 policy for Muse.Root.exe ONLY so
		// Chromium/WebView2 routes through the active proxy (or bypasses stale
		// system proxies with --no-proxy-server in TUN mode) even though
		// Muse.Core strips WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS.
		policyErr := SetWebView2PerAppArgsWithOptions(opts.ProxyURL, opts.Locale, opts.NoProxy)
		if policyErr != nil {
			// Fall back to WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS in HKCU\Environment
			// (set below) instead of aborting the whole launch if policy write fails.
			res.Warnings = append(res.Warnings, fmt.Sprintf("per-app WebView2 proxy policy failed (falling back to env): %v", policyErr))
		}
		// Muse is an MSIX app that requires AppModel activation so Windows
		// loads the WindowsAppRuntime dependency graph (Microsoft.ui.xaml.dll);
		// direct Muse.Root.exe fails with DllNotFoundException (0x8007007E).
		// Snapshot ONLY HKCU\Environment (NEVER touch Windows system proxy in
		// HKCU\...\Internet Settings), temporarily set the per-launch env vars
		// for the ~1.5s activation window, launch via AppsFolder, wait until
		// Muse.Root.exe starts, and immediately restore HKCU\Environment.
		envNames := append(append([]string(nil), canonicalUserEnvVars()...), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
		prevVals := map[string]string{}
		prevHas := map[string]bool{}
		if k, err := win32.OpenKey(win32.HKCU, userEnvKey, false); err == nil {
			for _, name := range envNames {
				if v, ok := k.ReadString(name); ok {
					prevVals[name] = v
					prevHas[name] = true
				}
			}
			k.Close()
		}
		// Never snapshot and replay leftover cleaner-owned proxy vars from an
		// older un-restored cleaner run; restoring them would poison other apps
		// (e.g. TUN VPN clients like Windscribe) after Muse launches.
		if isCleanerOwnedEnvBackup(prevVals, prevHas) {
			prevVals = map[string]string{}
			prevHas = map[string]bool{}
		}
		restoreUserEnv := func() {
			if k, err := win32.CreateKey(win32.HKCU, userEnvKey); err == nil {
				for _, name := range envNames {
					if prevHas[name] {
						_ = k.WriteString(name, prevVals[name])
					} else {
						_ = k.DeleteValue(name)
					}
				}
				k.Close()
			}
			win32.BroadcastEnvChange()
		}
		if opts.NoProxy || opts.ProxyURL != "" || opts.Locale != "" {
			ek, err := win32.CreateKey(win32.HKCU, userEnvKey)
			if err != nil {
				return res, fmt.Errorf("per-process env open failed: %w", err)
			}
			var vals map[string]string
			if opts.NoProxy {
				// Clear user-level proxy vars and set NO_PROXY=* for Muse's
				// activation window so .NET HttpClient bypasses any stale
				// HKLM HTTP_PROXY/HTTPS_PROXY and uses the TUN adapter.
				vals = map[string]string{"NO_PROXY": "*"}
				for _, name := range envNames {
					if name != "NO_PROXY" {
						_ = ek.DeleteValue(name)
					}
				}
			} else if opts.ProxyURL != "" {
				vals = userEnvValues(opts.ProxyURL)
			} else {
				vals = map[string]string{}
			}
			if policyErr != nil {
				wvArgs, werr := BuildWebView2ArgsWithOptions(opts.ProxyURL, opts.Locale, opts.NoProxy)
				if werr != nil {
					ek.Close()
					restoreUserEnv()
					return res, werr
				}
				if wvArgs != "" {
					vals["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = wvArgs
				}
			}
			for _, name := range envNames {
				if v, ok := vals[name]; ok {
					if err := ek.WriteString(name, v); err != nil {
						ek.Close()
						restoreUserEnv()
						return res, fmt.Errorf("per-process env set %s: %w", name, err)
					}
				}
			}
			ek.Close()
			win32.BroadcastEnvChange()
		}
		defer restoreUserEnv()
		if err := win32.ShellOpen(appsFolderID()); err != nil {
			return res, fmt.Errorf("failed to activate Muse via AppsFolder: %w", err)
		}
		if !waitImageRunning("Muse.Root.exe", 8*time.Second) {
			return res, fmt.Errorf("Muse.Root.exe did not start after AppsFolder activation")
		}
		// Give Muse.Root.exe a brief moment to finish reading its environment
		// block and spawn initial helpers before restoring HKCU\Environment.
		time.Sleep(1500 * time.Millisecond)
		res.Launched = true
		return res, nil
	}
	if opts.ProxyURL != "" {
		if err := ApplyProxySettings(opts.ProxyURL); err != nil {
			return res, fmt.Errorf("atomic proxy apply failed: %w", err)
		}
	}
	if opts.Locale != "" {
		// External/TUN mode: system proxy (or tunnel) routes traffic, but
		// WebView2 still needs --lang so its language matches the synced
		// globalization state instead of the Windows language list.
		if err := SetWebView2PerAppArgs(opts.ProxyURL, opts.Locale); err != nil {
			// System proxy already routes traffic in external/TUN mode; do not abort
			// launch if HKCU\SOFTWARE\Policies is locked down.
			res.Warnings = append(res.Warnings, fmt.Sprintf("per-app WebView2 language policy failed (continuing): %v", err))
		}
	}
	// Activate via MSIX AppUserModelID first so Windows loads the
	// WindowsAppRuntime dependency graph (Microsoft.ui.xaml.dll); direct
	// Muse.Root.exe execution is only a fallback if ShellOpen fails.
	if err := win32.ShellOpen(appsFolderID()); err == nil {
		if waitImageRunning("Muse.Root.exe", 6*time.Second) {
			res.Launched = true
			return res, nil
		}
	}
	cmd := exec.Command(exePath)
	cmd.Env = append(os.Environ(), injectedEnv...)
	cmd.Dir = installLoc
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("failed to start Muse via AppsFolder or direct exe: %w", err)
	}
	if waitImageRunning("Muse.Root.exe", 4*time.Second) {
		res.Launched = true
		return res, nil
	}
	res.Launched = true
	return res, nil
}

// waitImageRunning polls until the image runs or the deadline passes.
func waitImageRunning(image string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if win32.IsImageRunning(image) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return win32.IsImageRunning(image)
}

// --- System proxy + user env (native registry, atomic apply) ---

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
const userEnvKey = `Environment`

// localProxyBypass is the ProxyOverride list: loopback only. LAN ranges were
// dropped so WinINET paths cannot bypass the proxy for LAN/dotless hosts.
const localProxyBypass = "localhost;127.*;::1"

// ProxyBypassList returns the ProxyOverride value used for proxyURL:
// loopback entries plus the proxy host itself when it is not loopback.
func ProxyBypassList(proxyURL string) string {
	host := proxyHostPort(proxyURL)
	host = strings.Split(host, ":")[0]
	if host == "" || host == "127.0.0.1" || strings.EqualFold(host, "localhost") {
		return localProxyBypass
	}
	return localProxyBypass + ";" + host
}

func proxyHostPort(proxyURL string) string {
	hostPort := strings.TrimSpace(proxyURL)
	for _, prefix := range []string{"socks5h://", "socks5://", "https://", "http://"} {
		hostPort = strings.TrimPrefix(hostPort, prefix)
	}
	return hostPort
}

// winINETProxyServer renders proxyURL as a WinINET ProxyServer value. A
// SOCKS proxy must carry the socks= prefix; a bare host:port is read by
// WinINET (and WinHTTP) as an HTTP proxy, which silently breaks every
// consumer that honors the system proxy. Empty or unsupported schemes are
// an error, never a bare host:port guess.
func winINETProxyServer(proxyURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil {
		return "", fmt.Errorf("invalid proxy URL %q: %w", proxyURL, err)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("invalid proxy URL %q: missing host", proxyURL)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "socks5", "socks5h":
		return "socks=" + parsed.Host, nil
	case "http", "https":
		return parsed.Host, nil
	default:
		return "", fmt.Errorf("unsupported proxy scheme in %q (want http, https, socks5 or socks5h)", proxyURL)
	}
}

// userEnvProxyVars are written to HKCU\Environment so every new process in
// the user session inherits the proxy.
var userEnvProxyVars = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
	"NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY",
}

func userEnvValues(proxyURL string) map[string]string {
	return map[string]string{
		"HTTP_PROXY": proxyURL, "HTTPS_PROXY": proxyURL, "ALL_PROXY": proxyURL,
		"http_proxy": proxyURL, "https_proxy": proxyURL, "all_proxy": proxyURL,
		"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY": "1",
	}
}

// proxySnapshot captures the pre-apply proxy state for atomic rollback.
type proxySnapshot struct {
	enable   uint32
	server   string
	override string
	env      map[string]string
	envHas   map[string]bool
}

func takeProxySnapshot() proxySnapshot {
	snap := proxySnapshot{env: map[string]string{}, envHas: map[string]bool{}}
	if k, err := win32.OpenKey(win32.HKCU, internetSettingsKey, false); err == nil {
		snap.enable, _ = k.ReadDWORD("ProxyEnable")
		snap.server, _ = k.ReadString("ProxyServer")
		snap.override, _ = k.ReadString("ProxyOverride")
		k.Close()
	}
	if k, err := win32.OpenKey(win32.HKCU, userEnvKey, false); err == nil {
		for _, name := range userEnvProxyVars {
			if v, ok := k.ReadString(name); ok {
				snap.env[name] = v
				snap.envHas[name] = true
			}
		}
		k.Close()
	}
	return snap
}

// envValCI looks up a Windows registry env var name case-insensitively,
// because HKCU\Environment value names are case-insensitive (HTTP_PROXY and
// http_proxy refer to the exact same registry value).
func envValCI(vals map[string]string, has map[string]bool, name string) (string, bool) {
	if has[name] {
		return vals[name], true
	}
	for k, ok := range has {
		if ok && strings.EqualFold(k, name) {
			return vals[k], true
		}
	}
	return "", false
}

// canonicalUserEnvVars returns userEnvProxyVars deduplicated case-insensitively
// (preserving first occurrence) for Windows registry writes/deletes.
func canonicalUserEnvVars() []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range userEnvProxyVars {
		upper := strings.ToUpper(name)
		if !seen[upper] {
			seen[upper] = true
			out = append(out, name)
		}
	}
	return out
}

func (s proxySnapshot) restore() {
	if k, err := win32.CreateKey(win32.HKCU, internetSettingsKey); err == nil {
		_ = k.WriteDWORD("ProxyEnable", s.enable)
		if s.server != "" {
			_ = k.WriteString("ProxyServer", s.server)
		} else {
			_ = k.DeleteValue("ProxyServer")
		}
		if s.override != "" {
			_ = k.WriteString("ProxyOverride", s.override)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
		k.Close()
	}
	if k, err := win32.CreateKey(win32.HKCU, userEnvKey); err == nil {
		for _, name := range canonicalUserEnvVars() {
			if val, ok := envValCI(s.env, s.envHas, name); ok {
				_ = k.WriteString(name, val)
			} else {
				_ = k.DeleteValue(name)
			}
		}
		k.Close()
	}
	win32.BroadcastEnvChange()
	win32.BroadcastSettingChange()
}

// systemProxyBackupPath is where the pre-cleaner system proxy state is kept.
func systemProxyBackupPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, "Muse-Backups")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, "system-proxy-backup.json"), nil
}

// systemProxyJournal is the structured pre-apply backup for Windows System
// Proxy and HKCU\Environment proxy variables. Version 2 stores both in one
// atomic JSON file so rollback never loses track of empty values or env vars.
type systemProxyJournal struct {
	Version             int               `json:"version"`
	ProxyEnable         uint32            `json:"proxyEnable"`
	ProxyServer         string            `json:"proxyServer"`
	ProxyOverride       string            `json:"proxyOverride"`
	AppliedServer       string            `json:"appliedServer"`
	Env                 map[string]string `json:"env,omitempty"`
	EnvHas              map[string]bool   `json:"envHas,omitempty"`
	SystemProxyRestored bool              `json:"systemProxyRestored,omitempty"`
	UserEnvRestored     bool              `json:"userEnvRestored,omitempty"`
}

// isCleanerOwnedEnvBackup reports whether a saved HKCU\Environment snapshot
// contains Muse Cleaner's own signature pair (NODE_USE_ENV_PROXY=1 together
// with NO_PROXY=localhost,127.0.0.1,::1). That pair is written only by
// userEnvValues(); if it appears in a backup, the backup was captured on top
// of a previous un-restored cleaner run and must NOT be replayed as the
// user's original environment.
func isCleanerOwnedEnvBackup(env map[string]string, envHas map[string]bool) bool {
	nodeVal, hasNode := envValCI(env, envHas, "NODE_USE_ENV_PROXY")
	noProxyVal, hasNoProxy := envValCI(env, envHas, "NO_PROXY")
	return hasNode && strings.TrimSpace(nodeVal) == "1" &&
		hasNoProxy && strings.EqualFold(strings.TrimSpace(noProxyVal), "localhost,127.0.0.1,::1")
}

// cleanupCompletedJournal removes the journal and legacy env backup once both
// System Proxy and User Env have been restored, so stale backups never linger.
func cleanupCompletedJournal(path string, j systemProxyJournal) {
	if path == "" || !j.SystemProxyRestored || !j.UserEnvRestored {
		return
	}
	_ = os.Remove(path)
	envBackup := strings.Replace(path, "system-proxy-backup.json", "user-env-proxy-backup.txt", 1)
	if envBackup != path {
		_ = os.Remove(envBackup)
	}
}

func readSystemProxyJournal(path string) (systemProxyJournal, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return systemProxyJournal{}, false
	}
	var j systemProxyJournal
	if err := json.Unmarshal(data, &j); err == nil && j.Version >= 2 {
		if j.Env == nil {
			j.Env = map[string]string{}
		}
		if j.EnvHas == nil {
			j.EnvHas = map[string]bool{}
		}
		if isCleanerOwnedEnvBackup(j.Env, j.EnvHas) {
			j.Env = map[string]string{}
			j.EnvHas = map[string]bool{}
		}
		return j, true
	}
	// Legacy v1 format: {"ProxyEnable": "0x0", "ProxyServer": "...", ...}
	var legacy struct {
		ProxyEnable   string `json:"ProxyEnable"`
		ProxyServer   string `json:"ProxyServer"`
		ProxyOverride string `json:"ProxyOverride"`
		AppliedServer string `json:"AppliedServer"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil {
		return systemProxyJournal{}, false
	}
	j = systemProxyJournal{
		Version:       1,
		ProxyServer:   legacy.ProxyServer,
		ProxyOverride: legacy.ProxyOverride,
		AppliedServer: legacy.AppliedServer,
		Env:           map[string]string{},
		EnvHas:        map[string]bool{},
	}
	if strings.HasSuffix(strings.TrimSpace(legacy.ProxyEnable), "1") {
		j.ProxyEnable = 1
	}
	// If a legacy backup recorded ProxyEnable=0 alongside our own AppliedServer,
	// clear the stale server/override so rollback leaves clean direct access.
	if j.ProxyEnable == 0 && j.AppliedServer != "" && j.ProxyServer == j.AppliedServer {
		j.ProxyServer = ""
		j.ProxyOverride = ""
	}
	envBackup := strings.Replace(path, "system-proxy-backup.json", "user-env-proxy-backup.txt", 1)
	if envData, err := os.ReadFile(envBackup); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(envData), "\r\n", "\n"), "\n") {
			if idx := strings.Index(line, "="); idx > 0 {
				k := line[:idx]
				v := line[idx+1:]
				if v != "" {
					j.Env[k] = v
					j.EnvHas[k] = true
				}
			}
		}
	}
	if isCleanerOwnedEnvBackup(j.Env, j.EnvHas) {
		j.Env = map[string]string{}
		j.EnvHas = map[string]bool{}
	}
	return j, true
}

func writeSystemProxyJournal(path string, j systemProxyJournal) error {
	j.Version = 2
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// backupSystemProxyJournal saves the pre-apply system proxy + user env
// state before every apply (per-apply journal, same rule as envsync).
// If the current state is still what a previous un-restored apply set, the
// older original is kept so our own applied value never becomes "original".
func backupSystemProxyJournal(appliedServer string) error {
	path, err := systemProxyBackupPath()
	if err != nil {
		return err
	}
	snap := takeProxySnapshot()
	if existing, ok := readSystemProxyJournal(path); ok &&
		!existing.SystemProxyRestored && !existing.UserEnvRestored &&
		existing.AppliedServer != "" && snap.server == existing.AppliedServer {
		return nil // previous apply still in effect; keep its original
	}
	env := snap.env
	envHas := snap.envHas
	if isCleanerOwnedEnvBackup(env, envHas) {
		env = map[string]string{}
		envHas = map[string]bool{}
	}
	j := systemProxyJournal{
		Version:       2,
		ProxyEnable:   snap.enable,
		ProxyServer:   snap.server,
		ProxyOverride: snap.override,
		AppliedServer: appliedServer,
		Env:           env,
		EnvHas:        envHas,
	}
	return writeSystemProxyJournal(path, j)
}

// ApplyProxySettingsChanged atomically applies the system proxy + user env for
// proxyURL and reports whether any system setting was modified (false when the
// user's VPN/V2Ray client already owned the exact same system proxy).
func ApplyProxySettingsChanged(proxyURL string) (bool, error) {
	hostPort, err := winINETProxyServer(proxyURL)
	if err != nil {
		return false, err
	}
	snap := takeProxySnapshot()
	// Respect a proxy the user's VPN/V2Ray client already set to the
	// same endpoint: nothing to change, nothing to fight over.
	if snap.enable == 1 && snap.server == hostPort {
		return false, nil
	}
	if err := backupSystemProxyJournal(hostPort); err != nil {
		return false, fmt.Errorf("backup system proxy journal: %w", err)
	}
	fail := func(err error) (bool, error) {
		snap.restore()
		return false, err
	}
	k, err := win32.CreateKey(win32.HKCU, internetSettingsKey)
	if err != nil {
		return fail(err)
	}
	if err := k.WriteDWORD("ProxyEnable", 1); err != nil {
		k.Close()
		return fail(err)
	}
	if err := k.WriteString("ProxyServer", hostPort); err != nil {
		k.Close()
		return fail(err)
	}
	if err := k.WriteString("ProxyOverride", ProxyBypassList(proxyURL)); err != nil {
		k.Close()
		return fail(err)
	}
	k.Close()

	ek, err := win32.CreateKey(win32.HKCU, userEnvKey)
	if err != nil {
		return fail(err)
	}
	values := userEnvValues(proxyURL)
	for _, name := range userEnvProxyVars {
		if err := ek.WriteString(name, values[name]); err != nil {
			ek.Close()
			return fail(fmt.Errorf("set user env %s: %w", name, err))
		}
	}
	ek.Close()
	win32.BroadcastEnvChange()
	win32.BroadcastSettingChange()

	// Read back and verify.
	if err := VerifyProxySettings(proxyURL); err != nil {
		return fail(fmt.Errorf("read-back verification failed: %w", err))
	}
	return true, nil
}

// ApplyProxySettings atomically applies the system proxy + user env for
// proxyURL: snapshot old values, write new ones, read back and verify every
// value; on any mismatch the snapshot is restored and an error returned.
func ApplyProxySettings(proxyURL string) error {
	_, err := ApplyProxySettingsChanged(proxyURL)
	return err
}

// VerifyProxySettings reads back the system proxy + user env and checks
// they match proxyURL exactly.
func VerifyProxySettings(proxyURL string) error {
	hostPort, err := winINETProxyServer(proxyURL)
	if err != nil {
		return err
	}
	k, err := win32.OpenKey(win32.HKCU, internetSettingsKey, false)
	if err != nil {
		return err
	}
	enable, _ := k.ReadDWORD("ProxyEnable")
	server, _ := k.ReadString("ProxyServer")
	override, _ := k.ReadString("ProxyOverride")
	k.Close()
	if enable != 1 {
		return fmt.Errorf("ProxyEnable=%d, want 1", enable)
	}
	if server != hostPort {
		return fmt.Errorf("ProxyServer=%q, want %q", server, hostPort)
	}
	if override != ProxyBypassList(proxyURL) {
		return fmt.Errorf("ProxyOverride=%q, want %q", override, ProxyBypassList(proxyURL))
	}
	ek, err := win32.OpenKey(win32.HKCU, userEnvKey, false)
	if err != nil {
		return err
	}
	defer ek.Close()
	values := userEnvValues(proxyURL)
	for _, name := range userEnvProxyVars {
		got, ok := ek.ReadString(name)
		if !ok || got != values[name] {
			return fmt.Errorf("user env %s=%q, want %q", name, got, values[name])
		}
	}
	return nil
}

// EnsureWindowsSystemProxy configures the system proxy (kept for CLI
// compatibility; delegates to the atomic apply).
func EnsureWindowsSystemProxy(proxyURL string) error {
	return ApplyProxySettings(proxyURL)
}

// SetUserProxyEnv writes only the user-env part (atomic with read-back).
func SetUserProxyEnv(proxyURL string) error {
	if strings.TrimSpace(proxyURL) == "" {
		return fmt.Errorf("empty proxy URL")
	}
	return ApplyProxySettings(proxyURL)
}

// RestoreUserProxyEnv restores the backed-up HKCU\Environment proxy variables
// (or deletes all 9 proxy variables when no backup exists) and verifies
// read-back.
func RestoreUserProxyEnv() error {
	path, _ := systemProxyBackupPath()
	j, hasJournal := readSystemProxyJournal(path)
	if hasJournal && j.UserEnvRestored {
		return nil
	}
	k, err := win32.CreateKey(win32.HKCU, userEnvKey)
	if err != nil {
		return err
	}
	var errs []string
	canon := canonicalUserEnvVars()
	for _, name := range canon {
		if val, ok := envValCI(j.Env, j.EnvHas, name); hasJournal && ok {
			if err := k.WriteString(name, val); err != nil {
				errs = append(errs, fmt.Sprintf("write %s: %v", name, err))
			}
		} else {
			if err := k.DeleteValue(name); err != nil {
				errs = append(errs, fmt.Sprintf("delete %s: %v", name, err))
			}
		}
	}
	k.Close()
	win32.BroadcastEnvChange()
	if len(errs) > 0 {
		return fmt.Errorf("restore user proxy env: %s", strings.Join(errs, "; "))
	}
	// Read-back verification.
	vk, err := win32.OpenKey(win32.HKCU, userEnvKey, false)
	if err == nil {
		defer vk.Close()
		for _, name := range canon {
			got, ok := vk.ReadString(name)
			if wantVal, wantOK := envValCI(j.Env, j.EnvHas, name); hasJournal && wantOK {
				if !ok || got != wantVal {
					return fmt.Errorf("user env %s read-back %q (present=%v), want %q", name, got, ok, wantVal)
				}
			} else if ok {
				return fmt.Errorf("user env %s still present (%q) after restore", name, got)
			}
		}
	}
	if hasJournal && path != "" {
		j.UserEnvRestored = true
		_ = writeSystemProxyJournal(path, j)
		cleanupCompletedJournal(path, j)
	}
	return nil
}

// RestoreWindowsSystemProxy puts back the exact system proxy state saved by
// backupSystemProxyJournal (deleting ProxyServer/ProxyOverride when they were
// absent before), flushes WinINET + WM_SETTINGCHANGE, and verifies read-back.
// Without a backup it disables ProxyEnable and clears ProxyServer/ProxyOverride.
func RestoreWindowsSystemProxy() error {
	path, err := systemProxyBackupPath()
	if err != nil {
		return err
	}
	j, hasJournal := readSystemProxyJournal(path)
	if hasJournal && j.SystemProxyRestored {
		return nil
	}
	wantEnable := uint32(0)
	wantServer := ""
	wantOverride := ""
	if hasJournal {
		wantEnable = j.ProxyEnable
		wantServer = j.ProxyServer
		wantOverride = j.ProxyOverride
	}
	k, err := win32.CreateKey(win32.HKCU, internetSettingsKey)
	if err != nil {
		return err
	}
	if err := k.WriteDWORD("ProxyEnable", wantEnable); err != nil {
		k.Close()
		return err
	}
	if wantServer != "" {
		if err := k.WriteString("ProxyServer", wantServer); err != nil {
			k.Close()
			return err
		}
	} else {
		if err := k.DeleteValue("ProxyServer"); err != nil {
			k.Close()
			return err
		}
	}
	if wantOverride != "" {
		if err := k.WriteString("ProxyOverride", wantOverride); err != nil {
			k.Close()
			return err
		}
	} else {
		if err := k.DeleteValue("ProxyOverride"); err != nil {
			k.Close()
			return err
		}
	}
	k.Close()
	win32.BroadcastSettingChange()

	// Read-back verification.
	vk, err := win32.OpenKey(win32.HKCU, internetSettingsKey, false)
	if err == nil {
		defer vk.Close()
		gotEnable, _ := vk.ReadDWORD("ProxyEnable")
		gotServer, hasServer := vk.ReadString("ProxyServer")
		gotOverride, hasOverride := vk.ReadString("ProxyOverride")
		if gotEnable != wantEnable {
			return fmt.Errorf("ProxyEnable read-back %d, want %d", gotEnable, wantEnable)
		}
		if wantServer != "" {
			if !hasServer || gotServer != wantServer {
				return fmt.Errorf("ProxyServer read-back %q, want %q", gotServer, wantServer)
			}
		} else if hasServer && gotServer != "" {
			return fmt.Errorf("ProxyServer still set to %q after restore", gotServer)
		}
		if wantOverride != "" {
			if !hasOverride || gotOverride != wantOverride {
				return fmt.Errorf("ProxyOverride read-back %q, want %q", gotOverride, wantOverride)
			}
		} else if hasOverride && gotOverride != "" {
			return fmt.Errorf("ProxyOverride still set to %q after restore", gotOverride)
		}
	}
	if hasJournal {
		j.SystemProxyRestored = true
		_ = writeSystemProxyJournal(path, j)
		cleanupCompletedJournal(path, j)
	}
	return nil
}

// CleanStaleCleanerUserEnv checks HKCU\Environment for leftover Muse Cleaner
// signature proxy variables (NODE_USE_ENV_PROXY=1 + NO_PROXY=localhost,127.0.0.1,::1)
// from an older un-restored run and removes them cleanly without touching any
// user-configured proxy variables.
func CleanStaleCleanerUserEnv() (bool, error) {
	vals := map[string]string{}
	has := map[string]bool{}
	k, err := win32.OpenKey(win32.HKCU, userEnvKey, false)
	if err != nil {
		return false, nil
	}
	for _, name := range canonicalUserEnvVars() {
		if v, ok := k.ReadString(name); ok {
			vals[name] = v
			has[name] = true
		}
	}
	k.Close()
	if !isCleanerOwnedEnvBackup(vals, has) {
		return false, nil
	}
	wk, err := win32.CreateKey(win32.HKCU, userEnvKey)
	if err != nil {
		return false, err
	}
	for _, name := range append(canonicalUserEnvVars(), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") {
		if err := wk.DeleteValue(name); err != nil {
			wk.Close()
			return false, err
		}
	}
	wk.Close()
	win32.BroadcastEnvChange()
	return true, nil
}

// CloseMuse closes the full Muse process tree (graceful WM_CLOSE, then
// terminate children-first).
func CloseMuse() {
	// Generic names (sandbox.exe, createdump.exe) are not killed by name:
	// other apps use them too (P1-21). The tree walk from Muse.Root
	// covers Muse's own children.
	win32.CloseProcessTree("Muse.Root.exe", "Muse.ChromeHost.exe", "Muse.FileWorker.exe")
}
