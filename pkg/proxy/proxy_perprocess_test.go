package proxy

import (
	"testing"
)

func TestSanitizeWebView2ProxyAndEnvPairs(t *testing.T) {
	if got := SanitizeWebView2Proxy("socks5h://127.0.0.1:54321"); got != "socks5://127.0.0.1:54321" {
		t.Fatalf("SanitizeWebView2Proxy=%q, want socks5://127.0.0.1:54321", got)
	}
	pairs := proxyEnvPairs("socks5://127.0.0.1:54321")
	if len(pairs) == 0 {
		t.Fatal("expected non-empty proxyEnvPairs")
	}
	if got := proxyEnvPairs(""); got != nil {
		t.Fatalf("expected nil for empty proxyURL, got %v", got)
	}
}
