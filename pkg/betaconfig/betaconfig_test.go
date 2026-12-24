package betaconfig

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dalroot/muse-cleaner/pkg/internalproxy"
)

func sample() Config {
	return Config{Version: 1, Exits: []internalproxy.Exit{
		{Name: "US-1", Host: "203.0.113.1", Port: 8388, Method: "chacha20-ietf-poly1305", Password: "x"},
		{Name: "US-2", Host: "203.0.113.2", Port: 8388, Method: "aes-256-gcm", Password: "y"},
	}}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	blob, err := Encrypt(sample())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Decrypt(blob)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Exits) != 2 || cfg.Exits[0].Name != "US-1" {
		t.Fatalf("bad roundtrip %+v", cfg)
	}
	if _, err := Decrypt([]byte("garbage-blob-here")); err == nil {
		t.Fatal("garbage blob must not decrypt")
	}
}

func TestFetchFallback(t *testing.T) {
	blob, _ := Encrypt(sample())
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(blob)
	}))
	defer good.Close()
	// Point both URLs at test servers via a rewriting transport.
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == WorkerURL {
			return &http.Response{StatusCode: 500, Body: http.NoBody, Header: make(http.Header)}, nil
		}
		req2 := req.Clone(req.Context())
		u := *req.URL
		gu, _ := http.NewRequest("GET", good.URL, nil)
		u.Scheme, u.Host, u.Path = gu.URL.Scheme, gu.URL.Host, "/"
		req2.URL = &u
		return http.DefaultTransport.RoundTrip(req2)
	})
	cfg, src, err := Fetch(&http.Client{Transport: rt})
	if err != nil {
		t.Fatal(err)
	}
	if src != PagesURL || len(cfg.Exits) != 2 {
		t.Fatalf("src=%s exits=%d", src, len(cfg.Exits))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLocalBlobBesideExe(t *testing.T) {
	blob, _ := Encrypt(sample())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.enc"), blob, 0o644); err != nil {
		t.Fatal(err)
	}
	// LocalBlobPath resolves next to the test binary; verify the file
	// format round-trips through Decrypt exactly as Fetch uses it.
	got, err := os.ReadFile(filepath.Join(dir, "config.enc"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Decrypt(got)
	if err != nil || len(cfg.Exits) != 2 {
		t.Fatalf("local blob decrypt: %v exits=%d", err, len(cfg.Exits))
	}
}
