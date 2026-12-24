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
	PID       int    `json:"pid"`
	Port      int    `json:"port,omitempty"`
	Fence     bool   `json:"fence,omitempty"`
	Env       bool   `json:"env,omitempty"`
	Policy    bool   `json:"policy,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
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
	fence, env := betaFenceApplied, betaEnvApplied
	betaMu.Unlock()
	st, _ := loadInternalState()
	st.Fence = st.Fence || fence
	st.Env = st.Env || env
	if srv != nil {
		st.Policy = true
		st.Port = srv.Port()
	}
	saveInternalState(st)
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
	st, ok := loadInternalState()
	if !ok {
		return
	}
	if processAlive(st.PID) {
		return
	}
	logRunLine("startup reconciliation: previous cleaner (pid %d) died with fence=%v env=%v policy=%v port=%d; cleaning up",
		st.PID, st.Fence, st.Env, st.Policy, st.Port)
	proxy.ClearWebView2PerAppProxy()
	if st.Fence {
		if _, err := proxy.ForceProxyOff(); err != nil {
			logRunLine("startup reconciliation: fence removal failed: %v", err)
		} else {
			logRunLine("startup reconciliation: firewall fence removed")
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
	}
	clearInternalState()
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
	if !st.Fence && !st.Policy {
		clearInternalState()
	} else {
		saveInternalState(st)
	}
}
