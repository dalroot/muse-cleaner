package betaconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/internalproxy"
)

func TestSignAndVerifyEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cfg := Config{
		Version:   5,
		ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		Exits: []internalproxy.Exit{
			{Name: "de-1", Host: "198.51.100.10", Port: 443, Method: "aes-256-gcm", Password: "secret", Country: "DE"},
		},
	}
	if err := cfg.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := cfg.Verify(pub, now, 5); err != nil {
		t.Fatalf("Verify valid: %v", err)
	}
	// Anti-rollback check
	if err := cfg.Verify(pub, now, 6); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("expected rollback rejection, got %v", err)
	}
	// Expiry check
	if err := cfg.Verify(pub, now.Add(48*time.Hour), 5); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry rejection, got %v", err)
	}
	// Tamper check
	tampered := cfg
	tampered.Exits = []internalproxy.Exit{{Name: "evil", Host: "203.0.113.99", Port: 443, Method: "aes-256-gcm", Password: "x"}}
	if err := tampered.Verify(pub, now, 5); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected signature failure on tampered config, got %v", err)
	}
}
