package patcher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// IsWindowsAppsPath reports whether dir lives inside the protected
// WindowsApps store root. Nothing may be written there: the ACL denies
// it (Access is denied) and the store owns those bytes. The cleaner
// always works on its own unpacked copy instead.
func IsWindowsAppsPath(dir string) bool {
	norm := strings.ToLower(strings.ReplaceAll(dir, `\`, "/"))
	return strings.Contains(norm, "/windowsapps/")
}

// WorkRoot is where the cleaner's own unpacked Muse copies live:
// %LOCALAPPDATA%\MuseCleaner\work (user-writable, never WindowsApps).
func WorkRoot() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(base, "MuseCleaner", "work"), nil
}

// PrepareWorkDir returns a writable directory holding the Muse build
// that AutoFix may patch and launch:
//
//   - install already outside WindowsApps (loose/unpacked): used as-is.
//   - install inside WindowsApps: a full copy is prepared under
//     workRoot/unpacked-<version>, copied to a temp sibling first,
//     hash-verified against the store bytes (exe + gate DLLs), then
//     renamed into place atomically. An existing copy of the same
//     version whose Analyze verdict is patched or patchable is reused;
//     a blocked/invalid copy is renamed aside (never deleted) and
//     recopied, with rollback of the rename on failure.
//
// Version-independent: the version only names the copy directory; gate
// identity stays semantic (Analyze decides, no version list).
func PrepareWorkDir(installLoc, workRoot string) (dir string, copied bool, err error) {
	if !IsWindowsAppsPath(installLoc) {
		return installLoc, false, nil
	}
	version := PackageVersionOf(installLoc)
	if version == "" {
		version = "unknown"
	}
	dest := filepath.Join(workRoot, "unpacked-"+version)
	if _, err := os.Stat(filepath.Join(dest, "Muse.Root.exe")); err == nil {
		if v := AnalyzeDir(dest).Verdict; v == VerdictPatched || v == VerdictPatchable {
			return dest, false, nil
		}
	}
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		return "", false, fmt.Errorf("create work root: %w", err)
	}
	tmp := fmt.Sprintf("%s.tmp-%d", dest, time.Now().UnixNano())
	if err := copyTree(installLoc, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return "", false, fmt.Errorf("copy Muse out of WindowsApps: %w", err)
	}
	for _, name := range append([]string{"Muse.Root.exe"}, gateDLLNames()...) {
		srcHash, err := fileSHA256(filepath.Join(installLoc, name))
		if err != nil {
			_ = os.RemoveAll(tmp)
			return "", false, fmt.Errorf("hash store %s: %w", name, err)
		}
		if err := verifyFileHash(filepath.Join(tmp, name), srcHash); err != nil {
			_ = os.RemoveAll(tmp)
			return "", false, fmt.Errorf("copied %s does not match store bytes: %w", name, err)
		}
	}
	var aside string
	if _, err := os.Stat(dest); err == nil {
		aside = fmt.Sprintf("%s.old-%d", dest, time.Now().UnixNano())
		if err := os.Rename(dest, aside); err != nil {
			_ = os.RemoveAll(tmp)
			return "", false, fmt.Errorf("move invalid copy aside: %w", err)
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		if aside != "" {
			_ = os.Rename(aside, dest) // rollback: exact previous state
		}
		_ = os.RemoveAll(tmp)
		return "", false, fmt.Errorf("activate unpacked copy: %w", err)
	}
	return dest, true, nil
}

func gateDLLNames() []string {
	var names []string
	for _, t := range patchTargets() {
		names = append(names, t.FileName)
	}
	return names
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return copyFile(path, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
