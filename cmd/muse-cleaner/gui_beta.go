package main

// Beta additions (0.8.0-beta): the "Muse internal proxy" switch and the
// Update button. Everything here is additive: with the switch OFF the app
// behaves exactly like v0.7.0 (user's own VPN/proxy). With it ON, the
// isolated internal core (pkg/internalproxy) serves Muse only, on a
// loopback port, and dies with the app. No Roozaneh purchase prompt.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/betaconfig"
	"github.com/dalroot/muse-cleaner/pkg/envsync"
	"github.com/dalroot/muse-cleaner/pkg/i18n"
	"github.com/dalroot/muse-cleaner/pkg/internalproxy"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/report"
	"github.com/dalroot/muse-cleaner/pkg/updater"
)

var betaMu sync.Mutex
var betaServer *internalproxy.Server
var betaFenceApplied bool
var betaEnvApplied bool
var betaProxyApplied bool

// betaEnabled caches the persisted switch. The paint and hit-test paths
// ask for it many times per frame; reading settings.json from disk there
// was a measurable source of UI slowness.
var betaEnabled atomic.Bool
var betaEnabledOnce sync.Once

// welcomeURL is the post-connection welcome page, a sub-path of the
// Muse Cleaner site. It opens in the user's browser only after a
// successful AutoFix run has launched Muse and verified its traffic
// (see jobAutoFix); never before, and at most once per successful run.
const welcomeURL = "https://dalroot.github.io/muse-cleaner/welcome/"

// welcomeOpened gates the welcome page to one open per AutoFix run;
// jobAutoFix resets it when a run starts.
var welcomeOpened atomic.Bool

func resetWelcomeGate() { welcomeOpened.Store(false) }

// openWelcomeIfConfigured opens the welcome page once per successful
// AutoFix run.
func openWelcomeIfConfigured() {
	if strings.TrimSpace(welcomeURL) != "" && welcomeOpened.CompareAndSwap(false, true) {
		openURL(welcomeURL)
	}
}

func markInternalProxyState(fenceApplied, envApplied, proxyApplied bool) {
	betaMu.Lock()
	betaFenceApplied = betaFenceApplied || fenceApplied
	betaEnvApplied = betaEnvApplied || envApplied
	betaProxyApplied = betaProxyApplied || proxyApplied
	betaMu.Unlock()
	persistInternalState()
}

// internalProxyEnabled reads the cached switch (loaded from disk once).
func internalProxyEnabled() bool {
	betaEnabledOnce.Do(func() {
		betaEnabled.Store(i18n.LoadSettings(filepath.Dir(runLogPath())).InternalProxy)
	})
	return betaEnabled.Load()
}

func setInternalProxyEnabled(on bool) {
	_ = internalProxyEnabled() // ensure the once-load ran before we store
	betaEnabled.Store(on)
	dir := filepath.Dir(runLogPath())
	st := i18n.LoadSettings(dir)
	st.InternalProxy = on
	_ = i18n.SaveSettings(dir, st)
	if !on {
		stopInternalProxy()
	}
}

// jobPing measures a real round trip through the internal proxy: SOCKS5
// connect (remote DNS) plus a TLS handshake to muse.ai. Result is shown
// inline right inside the Ping pill AND logged to last-run.log.
func (g *guiState) jobPing() {
	g.mu.Lock()
	if g.pingBusy {
		g.mu.Unlock()
		return
	}
	g.pingBusy = true
	g.pingText = "…"
	g.pingKind = 0
	g.mu.Unlock()
	g.postRefresh()

	failPing := func(err error) {
		logRunLine("ping FAIL: %v", err)
		promptAndSubmitReport(report.ErrorReport{
			CleanerVersion: Version,
			Stage:          "ping",
			ReasonCategory: "internal_proxy",
			ConnectionMode: "internal",
			ErrorText:      err.Error(),
		})
		label := "Fail"
		if rtl() {
			label = "خطا"
		}
		g.mu.Lock()
		g.pingBusy = false
		g.pingText = label
		g.pingKind = 2
		g.mu.Unlock()
		g.setVerdict(S().PingFailed, 2)
	}

	go func() {
		// Ping is strictly read-only: never call stopInternalProxy (which
		// closes Muse and removes the firewall fence) on a failed probe.
		betaMu.Lock()
		srv := betaServer
		betaMu.Unlock()
		if srv == nil {
			cfg, _, err := betaconfig.Fetch(nil)
			if err != nil {
				failPing(err)
				return
			}
			_, d, err := internalproxy.PickExitForMarkets(cfg.Exits, 6*time.Second, envsync.WindowsAppAvailable)
			if err != nil {
				failPing(err)
				return
			}
			ms := int(d.Milliseconds())
			logRunLine("ping OK: %d ms (exit TLS probe, read-only)", ms)
			g.mu.Lock()
			g.pingBusy = false
			g.pingText = fmt.Sprintf("%d ms", ms)
			g.pingKind = 1
			g.mu.Unlock()
			g.setVerdict(fmt.Sprintf(S().PingResult, num(ms)), 1)
			return
		}
		u, err := url.Parse(srv.URL())
		if err != nil {
			failPing(err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		start := time.Now()
		conn, err := proxy.DialSOCKS5(ctx, u.Host, "muse.ai:443")
		if err != nil {
			failPing(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		tlsConn := tls.Client(conn, &tls.Config{ServerName: "muse.ai", MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			failPing(err)
			return
		}
		ms := time.Since(start).Milliseconds()
		logRunLine("ping OK: %d ms (muse.ai TLS over internal proxy)", ms)
		g.mu.Lock()
		g.pingBusy = false
		g.pingText = fmt.Sprintf("%d ms", ms)
		g.pingKind = 1
		g.mu.Unlock()
		g.setVerdict(fmt.Sprintf(S().PingResult, num(int(ms))), 1)
	}()
}

// jobStop is the clean Stop button: close Muse, stop the core, clear the
// WebView2 policy, remove the fence and restore env, switch OFF.
func (g *guiState) jobStop() {
	go func() {
		g.mu.Lock()
		if g.running {
			g.mu.Unlock()
			return
		}
		g.running = true
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			g.running = false
			g.mu.Unlock()
		}()
		setInternalProxyEnabled(false) // stops the core and restores state
		g.setVerdict(S().Stopped, 1)
		g.invalidateAll()
		refreshStatusAsync()
	}()
}

// ensureInternalProxy fetches the encrypted config (Worker, then Pages
// fallback), probes both exits, starts the isolated core on the fastest
// healthy one and returns its socks5:// URL. Cached while running.
// probeInternalCore is a real SOCKS5+TLS round trip through the core,
// so a cached core whose exit died is detected instead of trusted
// forever (P1-11; condition: internal proxy must never lock the user
// out — a dead exit restarts/fails over, it does not sit dead).
func probeInternalCore(urlStr string) bool {
	u, err := url.Parse(urlStr)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := proxy.DialSOCKS5(ctx, u.Host, "muse.ai:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "muse.ai", MinVersion: tls.VersionTLS12})
	return tlsConn.HandshakeContext(ctx) == nil
}

func ensureInternalProxy() (string, error) {
	betaMu.Lock()
	if betaServer != nil {
		urlStr := betaServer.URL()
		betaMu.Unlock()
		if probeInternalCore(urlStr) {
			return urlStr, nil
		}
		// Cached core/exit is dead: stop it and rebuild with a fresh
		// exit selection instead of leaving Muse on a dead port.
		logRunLine("internal core health check failed; restarting with fresh exit selection")
		stopInternalProxy()
		betaMu.Lock()
	}
	defer betaMu.Unlock()
	cfg, _, err := betaconfig.Fetch(nil)
	if err != nil {
		return "", err
	}
	exit, _, err := internalproxy.PickExitForMarkets(cfg.Exits, 6*time.Second, envsync.WindowsAppAvailable)
	if err != nil {
		return "", err
	}
	srv, err := internalproxy.Start(exit)
	if err != nil {
		return "", err
	}
	betaServer = srv
	betaMu.Unlock()
	persistInternalState()
	betaMu.Lock()
	return srv.URL(), nil
}

func stopInternalProxy() {
	betaMu.Lock()
	srv := betaServer
	betaServer = nil
	undoFence := betaFenceApplied
	undoEnv := betaEnvApplied
	undoProxy := betaProxyApplied
	betaFenceApplied = false
	betaEnvApplied = false
	betaProxyApplied = false
	betaMu.Unlock()

	// Persisted flags make Stop/Exit work after a restart/crash too, when
	// the in-memory flags are gone (P0-3).
	st, hasState := loadInternalState()
	if hasState {
		undoFence = undoFence || st.Fence
		undoEnv = undoEnv || st.Env
		undoProxy = undoProxy || st.SystemProxy
	}
	if srv != nil || undoFence || undoProxy {
		// Close Muse first so it never runs unfenced or retries a dead port.
		proxy.CloseMuse()
	}
	if srv != nil {
		srv.Stop()
	}
	proxy.ClearWebView2PerAppProxy()

	remFence := undoFence
	remEnv := undoEnv
	remProxy := undoProxy

	if undoProxy {
		sysErr := proxy.RestoreWindowsSystemProxy()
		envErr := proxy.RestoreUserProxyEnv()
		if sysErr != nil || envErr != nil {
			logRunLine("stop: system proxy/env restore failed (sys=%v env=%v)", sysErr, envErr)
		} else {
			logRunLine("stop: system proxy + user env restored")
			remProxy = false
		}
	}
	if undoFence {
		if _, err := proxy.ForceProxyOff(); err != nil {
			logRunLine("stop: firewall fence removal failed: %v", err)
		} else {
			logRunLine("stop: firewall fence removed")
			remFence = false
		}
	}
	if undoEnv {
		if err := envsync.RestoreEnvSettings(); err != nil {
			logRunLine("stop: environment restore not applied: %v", err)
		} else {
			logRunLine("stop: timezone/locale/GeoID restored")
		}
		remEnv = false
	}
	if !remFence && !remEnv && !remProxy {
		clearInternalState()
	} else {
		saveInternalState(internalState{
			Fence:       remFence,
			Env:         remEnv,
			SystemProxy: remProxy,
		})
	}
}

func internalProxyRunning() bool {
	betaMu.Lock()
	defer betaMu.Unlock()
	return betaServer != nil
}

// toggleInternalProxy flips the switch, persists it, and when turning ON
// warms the core up in the background so AutoFix is instant. A warm-up
// failure only updates the verdict; the user's internet is untouched.
func (g *guiState) toggleInternalProxy() {
	on := !internalProxyEnabled()
	setInternalProxyEnabled(on)
	g.invalidateAll()
	refreshStatusAsync()
	if on {
		go func() {
			if _, err := ensureInternalProxy(); err != nil {
				g.setVerdict(S().PingFailed, 2)
			}
			refreshStatusAsync()
		}()
	}
}

// jobUpdate is the Update button: check GitHub, and if newer, download,
// verify SHA-256, swap and restart. Any failure changes nothing.
func (g *guiState) jobUpdate() {
	g.mu.Lock()
	if g.running {
		g.mu.Unlock()
		return
	}
	g.running = true
	g.doll = dollWorking
	g.verdict = S().UpdateChecking
	g.verdictK = 0
	g.mu.Unlock()
	g.postRefresh()
	go func() {
		rel, err := updater.Check(nil)
		if err != nil {
			g.finishJob(false)
			g.setVerdict(S().UpdateFailed, 2)
			return
		}
		if !updater.Newer(rel.TagName, Version) {
			g.finishJob(true)
			g.setVerdict(S().UpdateNone, 1)
			return
		}
		g.setVerdict(fmt.Sprintf(S().UpdateAvailable, rel.TagName), 0)
		tmp, err := updater.DownloadVerified(nil, rel)
		if err != nil {
			g.finishJob(false)
			g.setVerdict(S().UpdateFailed, 2)
			return
		}
		stopInternalProxy()
		self, err := updater.ApplyUpdate(tmp)
		if err != nil {
			g.finishJob(false)
			g.setVerdict(S().UpdateFailed, 2)
			return
		}
		// Start the new instance (it waits for our mutex), clear the
		// running flag so wmClose is honored, then close this one.
		cmd := exec.Command(self, "gui", "updated")
		cmd.Dir = filepath.Dir(self)
		if err := cmd.Start(); err != nil {
			g.finishJob(false)
			g.setVerdict(S().UpdateFailed, 2)
			return
		}
		g.finishJob(true)
		procPostMsg.Call(g.hwnd, wmClose, 0, 0)
	}()
}
