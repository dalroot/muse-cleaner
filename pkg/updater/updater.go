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
	return comparePrerelease(cPre, uPre) > 0
}

// comparePrerelease compares dot-separated prerelease identifiers per
// semver: numeric identifiers compare numerically (beta.11 > beta.9),
// numeric < alphanumeric, shorter set < longer when prefix-equal.
func comparePrerelease(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		ai, aErr := strconv.Atoi(as[i])
		bi, bErr := strconv.Atoi(bs[i])
		switch {
		case aErr == nil && bErr == nil:
			if ai != bi {
				if ai > bi {
					return 1
				}
				return -1
			}
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(as) > len(bs):
		return 1
	case len(as) < len(bs):
		return -1
	}
	return 0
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

// ApplyUpdate swaps the running executable with newExe without
// starting it: the caller starts the new instance and exits, so the
// single-instance mutex handover is explicit (P0-6). The new exe is
// written to a temp file beside the target, fsynced and renamed into
// place (P1-37); on any failure the old exe is restored.
func ApplyUpdate(newExe string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(newExe)
	if err != nil {
		return "", err
	}
	tmp := self + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	old := self + ".old"
	os.Remove(old)
	if err := os.Rename(self, old); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("rename current exe: %w", err)
	}
	if err := os.Rename(tmp, self); err != nil {
		os.Rename(old, self)
		return "", fmt.Errorf("install new exe: %w", err)
	}
	os.Remove(newExe)
	return self, nil
}
