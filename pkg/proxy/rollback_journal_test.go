package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemProxyJournalV2RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system-proxy-backup.json")
	in := systemProxyJournal{
		Version:       2,
		ProxyEnable:   0,
		ProxyServer:   "",
		ProxyOverride: "",
		AppliedServer: "127.0.0.1:10808",
		Env:           map[string]string{"HTTP_PROXY": "http://127.0.0.1:7890"},
		EnvHas:        map[string]bool{"HTTP_PROXY": true},
	}
	if err := writeSystemProxyJournal(path, in); err != nil {
		t.Fatalf("writeSystemProxyJournal: %v", err)
	}
	got, ok := readSystemProxyJournal(path)
	if !ok {
		t.Fatal("readSystemProxyJournal returned false")
	}
	if got.Version != 2 || got.ProxyEnable != 0 || got.ProxyServer != "" || got.AppliedServer != "127.0.0.1:10808" {
		t.Fatalf("unexpected journal: %+v", got)
	}
	if !got.EnvHas["HTTP_PROXY"] || got.Env["HTTP_PROXY"] != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected env in journal: %+v", got.Env)
	}
	if got.EnvHas["HTTPS_PROXY"] {
		t.Fatal("HTTPS_PROXY should not be marked present")
	}
}

func TestSystemProxyJournalLegacyV1Fallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system-proxy-backup.json")
	envPath := filepath.Join(dir, "user-env-proxy-backup.txt")
	legacyJSON := "{\n  \"ProxyEnable\": \"0x0\",\n  \"ProxyServer\": \"\",\n  \"ProxyOverride\": \"\",\n  \"AppliedServer\": \"127.0.0.1:10808\"\n}\n"
	legacyEnv := "HTTP_PROXY=\r\nHTTPS_PROXY=http://127.0.0.1:9000\r\nALL_PROXY=\r\n"
	if err := os.WriteFile(path, []byte(legacyJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(legacyEnv), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := readSystemProxyJournal(path)
	if !ok {
		t.Fatal("legacy v1 journal not read")
	}
	if got.Version != 1 || got.ProxyEnable != 0 || got.ProxyServer != "" || got.AppliedServer != "127.0.0.1:10808" {
		t.Fatalf("unexpected legacy journal: %+v", got)
	}
	if got.EnvHas["HTTP_PROXY"] || !got.EnvHas["HTTPS_PROXY"] || got.Env["HTTPS_PROXY"] != "http://127.0.0.1:9000" {
		t.Fatalf("unexpected legacy env: has=%+v vals=%+v", got.EnvHas, got.Env)
	}
}

func TestPoisonedBackupRejectedAndCleanedUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system-proxy-backup.json")
	envPath := filepath.Join(dir, "user-env-proxy-backup.txt")
	// Legacy v1 backup captured on top of a previous cleaner run:
	// ProxyEnable=0x0 with AppliedServer == ProxyServer, plus cleaner's
	// NODE_USE_ENV_PROXY=1 + NO_PROXY=localhost,127.0.0.1,::1 signature.
	legacyJSON := "{\n  \"ProxyEnable\": \"0x0\",\n  \"ProxyServer\": \"127.0.0.1:10808\",\n  \"ProxyOverride\": \"<local>\",\n  \"AppliedServer\": \"127.0.0.1:10808\"\n}\n"
	poisonedEnv := "HTTP_PROXY=http://127.0.0.1:10808\r\nHTTPS_PROXY=http://127.0.0.1:10808\r\nNO_PROXY=localhost,127.0.0.1,::1\r\nNODE_USE_ENV_PROXY=1\r\n"
	if err := os.WriteFile(path, []byte(legacyJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(poisonedEnv), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := readSystemProxyJournal(path)
	if !ok {
		t.Fatal("readSystemProxyJournal returned false")
	}
	if got.ProxyServer != "" || got.ProxyOverride != "" {
		t.Fatalf("stale AppliedServer should be cleared when ProxyEnable=0: %+v", got)
	}
	if len(got.Env) != 0 || len(got.EnvHas) != 0 {
		t.Fatalf("poisoned cleaner env should be rejected: env=%+v has=%+v", got.Env, got.EnvHas)
	}
	got.SystemProxyRestored = true
	got.UserEnvRestored = true
	cleanupCompletedJournal(path, got)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("completed journal should be removed, stat err=%v", err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("legacy env backup should be removed, stat err=%v", err)
	}
}

// TestLiveRollbackProof exercises real HKCU\...\Internet Settings and
// HKCU\Environment apply + restore + read-back verification for both:
//   (A) user originally had NO proxy (ProxyEnable=0, values absent), and
//   (B) user originally had their own VPN proxy (127.0.0.1:10808).
// Gated behind MUSE_LIVE_ROLLBACK_TEST=1 so ordinary unit tests never touch HKCU.
func TestLiveRollbackProof(t *testing.T) {
	if os.Getenv("MUSE_LIVE_ROLLBACK_TEST") != "1" {
		t.Skip("set MUSE_LIVE_ROLLBACK_TEST=1 to run live HKCU rollback proof")
	}
	origSnap := takeProxySnapshot()
	backupPath, err := systemProxyBackupPath()
	if err != nil {
		t.Fatal(err)
	}
	origBackup, origBackupErr := os.ReadFile(backupPath)
	defer func() {
		origSnap.restore()
		if origBackupErr == nil {
			_ = os.WriteFile(backupPath, origBackup, 0o644)
		} else {
			_ = os.Remove(backupPath)
		}
	}()

	// --- Scenario A: clean machine (ProxyEnable=0, no ProxyServer/Override, no env vars) ---
	_ = os.Remove(backupPath)
	cleanSnap := proxySnapshot{enable: 0, env: map[string]string{}, envHas: map[string]bool{}}
	cleanSnap.restore()

	beforeA := takeProxySnapshot()
	t.Logf("[Scenario A BEFORE] enable=%d server=%q override=%q envCount=%d", beforeA.enable, beforeA.server, beforeA.override, len(beforeA.env))

	changed, err := ApplyProxySettingsChanged("http://127.0.0.1:19991")
	if err != nil || !changed {
		t.Fatalf("Scenario A apply failed: changed=%v err=%v", changed, err)
	}
	midA := takeProxySnapshot()
	t.Logf("[Scenario A APPLIED] enable=%d server=%q override=%q HTTP_PROXY=%q envCount=%d", midA.enable, midA.server, midA.override, midA.env["HTTP_PROXY"], len(midA.env))
	if midA.enable != 1 || midA.server != "127.0.0.1:19991" || midA.env["HTTP_PROXY"] != "http://127.0.0.1:19991" {
		t.Fatalf("Scenario A apply did not take effect: %+v", midA)
	}

	if err := RestoreWindowsSystemProxy(); err != nil {
		t.Fatalf("Scenario A RestoreWindowsSystemProxy: %v", err)
	}
	if err := RestoreUserProxyEnv(); err != nil {
		t.Fatalf("Scenario A RestoreUserProxyEnv: %v", err)
	}
	afterA := takeProxySnapshot()
	t.Logf("[Scenario A RESTORED] enable=%d server=%q override=%q envCount=%d", afterA.enable, afterA.server, afterA.override, len(afterA.env))
	if afterA.enable != 0 || afterA.server != "" || afterA.override != "" || len(afterA.env) != 0 {
		t.Fatalf("Scenario A NOT restored cleanly: %+v", afterA)
	}

	// --- Scenario B: user already had VPN proxy (127.0.0.1:10808) ---
	_ = os.Remove(backupPath)
	vpnSnap := proxySnapshot{
		enable:   1,
		server:   "127.0.0.1:10808",
		override: "localhost;127.*;::1",
		env:      map[string]string{"HTTP_PROXY": "http://127.0.0.1:10808"},
		envHas:   map[string]bool{"HTTP_PROXY": true},
	}
	vpnSnap.restore()

	changed, err = ApplyProxySettingsChanged("http://127.0.0.1:19992")
	if err != nil || !changed {
		t.Fatalf("Scenario B apply failed: changed=%v err=%v", changed, err)
	}
	if err := RestoreWindowsSystemProxy(); err != nil {
		t.Fatalf("Scenario B RestoreWindowsSystemProxy: %v", err)
	}
	if err := RestoreUserProxyEnv(); err != nil {
		t.Fatalf("Scenario B RestoreUserProxyEnv: %v", err)
	}
	afterB := takeProxySnapshot()
	t.Logf("[Scenario B RESTORED] enable=%d server=%q override=%q HTTP_PROXY=%q envCount=%d", afterB.enable, afterB.server, afterB.override, afterB.env["HTTP_PROXY"], len(afterB.env))
	if afterB.enable != 1 || afterB.server != "127.0.0.1:10808" || afterB.env["HTTP_PROXY"] != "http://127.0.0.1:10808" || afterB.env["HTTPS_PROXY"] != "" {
		t.Fatalf("Scenario B NOT restored to exact VPN state: %+v", afterB)
	}
}
