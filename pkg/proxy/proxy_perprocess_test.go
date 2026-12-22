package proxy

import (
	"strings"
	"testing"
)

func TestBuildPerProcessEnvStripsStaleAndInjectsIsolated(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows\\System32",
		"HTTP_PROXY=socks5://127.0.0.1:10808",
		"https_proxy=http://127.0.0.1:9999",
		"ALL_PROXY=socks5://127.0.0.1:52696",
		"NO_PROXY=*.local",
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--proxy-server=http://1.2.3.4:8080",
	}
	got := BuildPerProcessEnv(base, "socks5h://127.0.0.1:54321")

	m := map[string]int{}
	vals := map[string]string{}
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry: %q", kv)
		}
		m[k]++
		vals[k] = v
	}

	if vals["PATH"] != `C:\Windows\System32` {
		t.Fatalf("PATH lost: %q", vals["PATH"])
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if m[k] != 1 {
			t.Fatalf("expected exactly 1 %s entry, got %d", k, m[k])
		}
		if vals[k] != "socks5h://127.0.0.1:54321" {
			t.Fatalf("%s=%q, want socks5h://127.0.0.1:54321", k, vals[k])
		}
	}
	if vals["NODE_USE_ENV_PROXY"] != "1" {
		t.Fatalf("NODE_USE_ENV_PROXY=%q, want 1", vals["NODE_USE_ENV_PROXY"])
	}
	wv := vals["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"]
	if !strings.Contains(wv, "--proxy-server=socks5://127.0.0.1:54321") {
		t.Fatalf("missing sanitized WebView2 proxy-server in %q", wv)
	}
	if !strings.Contains(wv, "--host-resolver-rules=") {
		t.Fatalf("missing host-resolver-rules in %q", wv)
	}
}

func TestBuildPerProcessEnvEmptyProxyStripsOverrides(t *testing.T) {
	base := []string{
		"USERPROFILE=C:\\Users\\test",
		"ALL_PROXY=socks5://127.0.0.1:52696",
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--proxy-server=socks5://127.0.0.1:52696",
	}
	got := BuildPerProcessEnv(base, "")
	for _, kv := range got {
		if strings.HasPrefix(strings.ToUpper(kv), "ALL_PROXY=") || strings.HasPrefix(strings.ToUpper(kv), "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=") {
			t.Fatalf("stale proxy var leaked: %q", kv)
		}
	}
	if len(got) != 1 || got[0] != "USERPROFILE=C:\\Users\\test" {
		t.Fatalf("unexpected env: %v", got)
	}
}
