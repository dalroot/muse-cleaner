package main

// Beta additions (0.8.0-beta): the "Muse internal proxy" switch and the
// Update button. Everything here is additive: with the switch OFF the app
// behaves exactly like v0.7.0 (user's own VPN/proxy). With it ON, the
// isolated internal core (pkg/internalproxy) serves Muse only, on a
// loopback port, and dies with the app. No Roozaneh purchase prompt.

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/betaconfig"
	"github.com/dalroot/muse-cleaner/pkg/envsync"
	"github.com/dalroot/muse-cleaner/pkg/i18n"
	"github.com/dalroot/muse-cleaner/pkg/internalproxy"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/updater"
)

var betaMu sync.Mutex
var betaServer *internalproxy.Server
var betaFenceApplied bool
var betaEnvApplied bool

func markInternalProxyState(fenceApplied, envApplied bool) {
	betaMu.Lock()
	betaFenceApplied = fenceApplied
	betaEnvApplied = envApplied
	betaMu.Unlock()
}

// internalProxyEnabled reads the persisted switch.
func internalProxyEnabled() bool {
	return i18n.LoadSettings(filepath.Dir(runLogPath())).InternalProxy
}

func setInternalProxyEnabled(on bool) {
	dir := filepath.Dir(runLogPath())
	st := i18n.LoadSettings(dir)
	st.InternalProxy = on
	_ = i18n.SaveSettings(dir, st)
	if !on {
		stopInternalProxy()
	}
}

// ensureInternalProxy fetches the encrypted config (Worker, then Pages
// fallback), probes both exits, starts the isolated core on the fastest
// healthy one and returns its socks5:// URL. Cached while running.
func ensureInternalProxy() (string, error) {
	betaMu.Lock()
	defer betaMu.Unlock()
	if betaServer != nil {
		return betaServer.URL(), nil
	}
	cfg, _, err := betaconfig.Fetch(nil)
	if err != nil {
		return "", err
	}
	exit, _, err := internalproxy.PickExit(cfg.Exits, 6*time.Second)
	if err != nil {
		return "", err
	}
	srv, err := internalproxy.Start(exit)
	if err != nil {
		return "", err
	}
	betaServer = srv
	return srv.URL(), nil
}

func stopInternalProxy() {
	betaMu.Lock()
	srv := betaServer
	betaServer = nil
	undoFence := betaFenceApplied
	undoEnv := betaEnvApplied
	betaFenceApplied = false
	betaEnvApplied = false
	betaMu.Unlock()

	if srv != nil {
		// Close Muse first so it doesn't keep retrying a dead ephemeral port.
		proxy.CloseMuse()
		srv.Stop()
	}
	proxy.ClearWebView2PerAppProxy()
	if undoFence {
		_, _ = proxy.ForceProxyOff()
	}
	if undoEnv {
		_ = envsync.RestoreEnvSettings()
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
				g.setVerdict(S().UpdateFailed, 2)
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
		if err := updater.ApplyAndRestart(tmp); err != nil {
			g.finishJob(false)
			g.setVerdict(S().UpdateFailed, 2)
			return
		}
		// New instance is running; close this one.
		procPostMsg.Call(g.hwnd, wmClose, 0, 0)
	}()
}
