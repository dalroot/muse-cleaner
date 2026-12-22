// Package updater implements the in-app "Update" button: compare the
// running version with the latest GitHub release, download the GUI asset,
// verify it against the release SHA256SUMS, swap the executable and
// restart. A failed check/download/verify changes nothing on disk.
package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const releasesAPI = "https://api.github.com/repos/dalroot/muse-cleaner/releases/latest"

// Release is the subset of the GitHub release payload we need.
type Release struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// ParseVersion splits "0.8.0-beta.1" into numeric core + prerelease.
func ParseVersion(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	core, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		out[i], _ = strconv.Atoi(parts[i])
	}
	return out, pre
}

// Newer reports whether candidate is strictly newer than current.
// A release beats its own prereleases (0.8.0 > 0.8.0-beta.1).
func Newer(candidate, current string) bool {
	c, cPre := ParseVersion(candidate)
	u, uPre := ParseVersion(current)
	for i := 0; i < 3; i++ {
		if c[i] != u[i] {
			return c[i] > u[i]
		}
	}
	if cPre == uPre {
		return false
	}
	if cPre == "" {
		return true
	}
	if uPre == "" {
		return false
	}
	return cPre > uPre
}

// Check fetches the latest release. client may be nil.
func Check(client *http.Client) (Release, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequest("GET", releasesAPI, nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("github releases: status %d", resp.StatusCode)
	}
	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return Release{}, err
	}
	return rel, nil
}

func (r Release) asset(suffix string) (string, string, bool) {
	for _, a := range r.Assets {
		if strings.HasSuffix(a.Name, suffix) {
			return a.Name, a.URL, true
		}
	}
	return "", "", false
}

// DownloadVerified downloads the GUI exe asset and checks its SHA-256
// against the release SHA256SUMS asset. Returns the temp file path.
func DownloadVerified(client *http.Client, rel Release) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	exeName, exeURL, ok := rel.asset("-gui.exe")
	if !ok {
		return "", errors.New("release has no GUI asset")
	}
	_, sumsURL, ok := rel.asset("SHA256SUMS.txt")
	if !ok {
		_, sumsURL, ok = rel.asset("SHA256SUMS")
	}
	if !ok {
		return "", errors.New("release has no SHA256SUMS; refusing unverified update")
	}
	sums, err := get(client, sumsURL, 1<<20)
	if err != nil {
		return "", err
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == exeName {
			want = strings.ToLower(fields[0])
		}
	}
	if want == "" {
		return "", fmt.Errorf("SHA256SUMS has no entry for %s", exeName)
	}
	data, err := get(client, exeURL, 64<<20)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return "", errors.New("downloaded update failed SHA-256 verification; nothing changed")
	}
	tmp, err := os.CreateTemp("", "muse-cleaner-update-*.exe")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	return tmp.Name(), nil
}

func get(client *http.Client, url string, limit int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: status %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// ApplyAndRestart swaps the running executable with newExe (rename the
// old one aside first; Windows allows renaming a running exe) and starts
// the new one. On any failure the old exe is restored.
func ApplyAndRestart(newExe string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return err
	}
	old := self + ".old"
	os.Remove(old)
	if err := os.Rename(self, old); err != nil {
		return fmt.Errorf("rename current exe: %w", err)
	}
	data, err := os.ReadFile(newExe)
	if err == nil {
		err = os.WriteFile(self, data, 0o755)
	}
	if err != nil {
		os.Rename(old, self)
		return fmt.Errorf("install new exe: %w", err)
	}
	cmd := exec.Command(self)
	cmd.Dir = filepath.Dir(self)
	if err := cmd.Start(); err != nil {
		os.Remove(self)
		os.Rename(old, self)
		return fmt.Errorf("restart updated exe: %w", err)
	}
	os.Remove(newExe)
	return nil
}
