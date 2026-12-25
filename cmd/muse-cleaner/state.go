package main

// Persistent internal-proxy state + startup reconciliation
// (full-code-review 2026-12-24, cause 3 / P0-3).
//
// The fence/env/policy cleanup flags used to live only in memory, so a
// crash, kill or logoff left the firewall fence, the WebView2 policy
// pointing at a dead ephemeral port and the synced environment behind,
// and Stop after a restart could not undo the fence or the environment.
// The applied state is now persisted next to the settings; on startup
// (GUI, and at the start of every AutoFix) a state whose owning process
// is gone is reconciled: policy cleared, fence removed, environment
// restored from the per-apply journal. Stop uses the persisted flags
// too, so it works after a restart.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/envsync"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/win32"
)

type internalState struct {
	PID         int    `json:"pid"`
	Port        int    `json:"port,omitempty"`
	Fence       bool   `json:"fence,omitempty"`
	Env         bool   `json:"env,omitempty"`
	Policy      bool   `json:"policy,omitempty"`
	SystemProxy bool   `json:"systemProxy,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

func internalStatePath() string {
	return filepath.Join(filepath.Dir(runLogPath()), "internal-state.json")
}

func saveInternalState(st internalState) {
	st.PID = os.Getpid()
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := internalStatePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, internalStatePath())
	}
}

func loadInternalState() (internalState, bool) {
	data, err := os.ReadFile(internalStatePath())
	if err != nil {
		return internalState{}, false
	}
	var st internalState
	if err := json.Unmarshal(data, &st); err != nil {
		return internalState{}, false
	}
	return st, true
}

func clearInternalState() {
	_ = os.Remove(internalStatePath())
}

// persistInternalState merges the in-memory flags into the state file.
func persistInternalState() {
	betaMu.Lock()
	srv := betaServer
	fence, env, sysProxy := betaFenceApplied, betaEnvApplied, betaProxyApplied
	betaMu.Unlock()
	st, _ := loadInternalState()
	st.Fence = st.Fence || fence
	st.Env = st.Env || env
	st.SystemProxy = st.SystemProxy || sysProxy
	if srv != nil {
		st.Policy = true
		st.Port = srv.Port()
	}
	saveInternalState(st)
}

func markInternalProxyPolicy(policy bool) {
	if !policy {
		return
	}
	st, _ := loadInternalState()
	st.Policy = true
	saveInternalState(st)
}

func clearInternalFenceFlag() {
	betaMu.Lock()
	betaFenceApplied = false
	betaMu.Unlock()
	st, ok := loadInternalState()
	if !ok {
		return
	}
	st.Fence = false
	if !st.Fence && !st.Env && !st.Policy && !st.SystemProxy {
		clearInternalState()
	} else {
		saveInternalState(st)
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	for _, p := range win32.ListProcesses() {
		if int(p.PID) == pid {
			return true
		}
	}
	return false
}

// reconcileStaleInternalState cleans up after a previous cleaner
// process that died without Stop. A state owned by a live process (the
// GUI holding the core) is left strictly alone.
func reconcileStaleInternalState() {
	// Self-heal any leftover cleaner-owned proxy env vars in HKCU\Environment
	// from an older version (e.g., v0.8.1) even if internal-state.json is missing
	// or did not record systemProxy=true.
	if cleaned, err := proxy.CleanStaleCleanerUserEnv(); err != nil {
		logRunLine("startup reconciliation: stale user env cleanup failed: %v", err)
	} else if cleaned {
		logRunLine("startup reconciliation: removed leftover cleaner-owned proxy vars from HKCU\\Environment")
	}

	st, ok := loadInternalState()
	if !ok {
		return
	}
	if processAlive(st.PID) {
		return
	}
	logRunLine("startup reconciliation: previous cleaner (pid %d) died with fence=%v env=%v policy=%v systemProxy=%v port=%d; cleaning up",
		st.PID, st.Fence, st.Env, st.Policy, st.SystemProxy, st.Port)
	proxy.ClearWebView2PerAppProxy()
	st.Policy = false
	st.Port = 0
	if st.SystemProxy {
		sysErr := proxy.RestoreWindowsSystemProxy()
		envErr := proxy.RestoreUserProxyEnv()
		if sysErr != nil || envErr != nil {
			logRunLine("startup reconciliation: system proxy/env restore failed (sys=%v env=%v)", sysErr, envErr)
		} else {
			logRunLine("startup reconciliation: system proxy + user env restored")
			st.SystemProxy = false
		}
	}
	if st.Fence {
		if _, err := proxy.ForceProxyOff(); err != nil {
			logRunLine("startup reconciliation: fence removal failed: %v", err)
		} else {
			logRunLine("startup reconciliation: firewall fence removed")
			st.Fence = false
		}
	}
	if st.Env {
		if err := envsync.RestoreEnvSettings(); err != nil {
			// A refusal here means the user changed the environment
			// after the apply; their newer settings win and are kept.
			logRunLine("startup reconciliation: environment restore not applied: %v", err)
		} else {
			logRunLine("startup reconciliation: timezone/locale/GeoID restored")
		}
		st.Env = false
	}
	if !st.Fence && !st.Env && !st.Policy && !st.SystemProxy {
		clearInternalState()
	} else {
		saveInternalState(st)
	}
}

// restoreEnvIfApplied restores the synced environment when the GUI
// exits, in every mode, so timezone/language changes never outlive the
// cleaner session and keep hitting Antigravity/OpenCode (condition 3).
// The per-apply journal makes this exact and refuses to overwrite
// newer user settings.
func restoreEnvIfApplied() {
	st, ok := loadInternalState()
	if !ok || !st.Env {
		return
	}
	if err := envsync.RestoreEnvSettings(); err != nil {
		logRunLine("exit: environment restore not applied: %v", err)
		return
	}
	st.Env = false
	if !st.Fence && !st.Policy && !st.SystemProxy {
		clearInternalState()
	} else {
		saveInternalState(st)
	}
}
