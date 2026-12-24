package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		cand, cur string
		want      bool
	}{
		{"v0.8.0", "0.7.0", true},
		{"v0.7.0", "0.7.0", false},
		{"v0.7.0", "0.8.0-beta.1", false},
		{"v0.8.0", "0.8.0-beta.1", true},
		{"v0.8.0-beta.2", "0.8.0-beta.1", true},
		{"v0.8.0-beta.1", "0.8.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.cand, c.cur); got != c.want {
			t.Errorf("Newer(%s,%s)=%v want %v", c.cand, c.cur, got, c.want)
		}
	}
}

func TestDownloadVerified(t *testing.T) {
	exe := []byte("fake-exe-bytes")
	sum := sha256.Sum256(exe)
	mux := http.NewServeMux()
	mux.HandleFunc("/exe", func(w http.ResponseWriter, r *http.Request) { w.Write(exe) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  muse-cleaner-v0.8.0-gui.exe\n", hex.EncodeToString(sum[:]))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var rel Release
	rel.TagName = "v0.8.0"
	rel.Assets = append(rel.Assets,
		struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}{"muse-cleaner-v0.8.0-gui.exe", srv.URL + "/exe"},
		struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		}{"SHA256SUMS.txt", srv.URL + "/sums"},
	)
	path, err := DownloadVerified(nil, rel)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	data, _ := os.ReadFile(path)
	if string(data) != string(exe) {
		t.Fatalf("downloaded %q", data)
	}
	// Corrupt sums must refuse.
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/exe", func(w http.ResponseWriter, r *http.Request) { w.Write(exe) })
	mux2.HandleFunc("/sums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%064d  muse-cleaner-v0.8.0-gui.exe\n", 0)
	})
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()
	rel.Assets[0].URL = srv2.URL + "/exe"
	rel.Assets[1].URL = srv2.URL + "/sums"
	if _, err := DownloadVerified(nil, rel); err == nil {
		t.Fatal("hash mismatch must refuse update")
	}
}

func TestNewerPrereleaseNumeric(t *testing.T) {
	if !Newer("0.8.0-beta.11", "0.8.0-beta.9") {
		t.Fatal("beta.11 should be newer than beta.9")
	}
	if Newer("0.8.0-beta.2", "0.8.0-beta.11") {
		t.Fatal("beta.2 should not be newer than beta.11")
	}
	if !Newer("0.8.0", "0.8.0-beta.11") {
		t.Fatal("release should beat prerelease")
	}
}
