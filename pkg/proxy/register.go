package proxy

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Loose dev identity for the cleaner's own unpacked copy.
//
// Root cause of the beta.10 registration failure, proven live on
// Muse 7.16: the Store package cannot be loose-registered over itself.
// With the Store registration present, Add-AppxPackage -Register is
// rejected with 0x80073CF9 "Rejecting a request to register from
// AppxBundleManifest.xml because the manifest is not in the package
// root" (the Store install is a bundle with a neutral resource
// package; the message is misleading, the root manifest is a plain
// <Package>). After removing the Store registration, registering the
// same identity is rejected with 0x80073CFF "Package ... with Windows
// Store origin cannot be sideloaded or installed using developer mode
// option" — Store origin is keyed to the identity AND the signature
// files in the copy. The root fix: give the copy a dev identity
// (Name MuseCleaner.Muse, Publisher CN=MuseCleanerDev, no
// PhoneIdentity, Store signature/blockmap/metadata moved aside),
// back up the app data, remove the Store registration, register the
// loose copy (retrying once: the first attempt repairs ACLs and
// reports Access is denied, the registration still lands), migrate
// the data to the new package family, and verify. Rollback: if
// registration fails with no package left, reinstall from the Store
// via winget and restore the data backup.
const (
	DevPackageName = "MuseCleaner.Muse"
	devPublisher   = "CN=MuseCleanerDev"
	storeProductID = "9PPFK9B2FP5M"
)

// ErrDeveloperModeRequired is returned when loose registration would require
// Developer Mode, BEFORE touching or removing the Store Muse registration.
var ErrDeveloperModeRequired = errors.New("developer mode required")

// RegisterLooseCopy registers the unpacked copy under the dev identity
// and migrates app data. origLoc/origFullName describe the currently
// registered package (Store build or an earlier loose copy).
//
// Safety invariant (Issue #36): NEVER remove the Store registration unless
// Windows Developer Mode is verified ON first.
func RegisterLooseCopy(dir, origLoc, origFullName string) error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("loose registration is Windows-only")
	}
	if !IsDeveloperModeEnabled() {
		return fmt.Errorf("%w: Developer Mode is OFF on this PC; refusing to remove Store Muse registration so your app stays safe. Your existing Muse install was left untouched", ErrDeveloperModeRequired)
	}
	manifest := filepath.Join(dir, "AppxManifest.xml")
	if err := validatePackageManifest(manifest); err != nil {
		return err
	}
	if err := rewriteDevIdentity(dir, manifest); err != nil {
		return err
	}
	// Already registered from this copy: nothing to do.
	if loc, err := FindMuseInstallLocation(); err == nil &&
		strings.EqualFold(filepath.Clean(loc), filepath.Clean(dir)) {
		return nil
	}
	backup, err := backupAppData()
	if err != nil {
		return err
	}
	if origFullName != "" && !strings.HasPrefix(origFullName, DevPackageName+"_") {
		if !IsDeveloperModeEnabled() {
			return fmt.Errorf("%w: Developer Mode turned OFF before Store removal; aborting safely", ErrDeveloperModeRequired)
		}
		if err := runPS("Remove-AppxPackage -Package '" + origFullName + "' -ErrorAction Stop"); err != nil {
			return fmt.Errorf("remove store registration: %w", err)
		}
	}
	regErr := registerManifest(manifest)
	loc, locErr := FindMuseInstallLocation()
	if locErr != nil || !strings.EqualFold(filepath.Clean(loc), filepath.Clean(dir)) {
		// First attempt may only repair ACLs; retry once.
		regErr = registerManifest(manifest)
		loc, locErr = FindMuseInstallLocation()
	}
	if locErr != nil || !strings.EqualFold(filepath.Clean(loc), filepath.Clean(dir)) {
		rb := rollbackToStore(backup)
		return fmt.Errorf("register unpacked copy failed: %v (verify: %v; rollback: %v)", regErr, locErr, rb)
	}
	if err := migrateAppData(backup); err != nil {
		return fmt.Errorf("registered loose copy but data migration failed: %w (backup kept at %s)", err, backup)
	}
	return nil
}

// rewriteDevIdentity stamps the dev identity over the copy manifest
// (Identity element only; dependency publishers stay Microsoft) and
// moves Store signature files aside so the copy has no Store origin.
func rewriteDevIdentity(dir, manifest string) error {
	data, err := os.ReadFile(manifest)
	if err != nil {
		return fmt.Errorf("loose copy manifest unreadable: %w", err)
	}
	s := string(data)
	s = regexp.MustCompile(`<Identity Name="[^"]+" Publisher="[^"]+"`).
		ReplaceAllString(s, `<Identity Name="`+DevPackageName+`" Publisher="`+devPublisher+`"`)
	s = regexp.MustCompile(`<mp:PhoneIdentity[^>]*/>`).ReplaceAllString(s, "")
	if err := os.WriteFile(manifest, []byte(s), 0o644); err != nil {
		return fmt.Errorf("rewrite dev identity: %w", err)
	}
	for _, name := range []string{"AppxSignature.p7x", "AppxBlockMap.xml", "AppxMetadata", "microsoft.system.package.metadata"} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			_ = os.Rename(p, p+".storebak")
		}
	}
	return nil
}

func appDataDir(family string) string {
	base := os.Getenv("LOCALAPPDATA")
	return filepath.Join(base, "Packages", family)
}

// backupAppData copies the current Muse app data aside before the
// Store registration is removed (removal deletes it; Preserve flags
// are dev-mode only). Returns "" when there is no data yet.
func backupAppData() (string, error) {
	src := appDataDir("Facebook.Muse_8xx8rvfyw5nnt")
	if _, err := os.Stat(src); err != nil {
		return "", nil
	}
	dst := filepath.Join(os.Getenv("LOCALAPPDATA"), "MuseCleaner",
		"data-backup-"+time.Now().Format("20060102150405"))
	if err := runPS("Copy-Item '" + src + "' '" + dst + "' -Recurse -Force -ErrorAction Stop"); err != nil {
		return "", fmt.Errorf("backup app data: %w", err)
	}
	return dst, nil
}

func migrateAppData(backup string) error {
	if backup == "" {
		return nil
	}
	family, err := MusePackageFamily()
	if err != nil {
		return err
	}
	dst := appDataDir(family)
	if _, err := os.Stat(filepath.Join(dst, "LocalState")); err == nil {
		return nil // data already present under the new family
	}
	return runPS("New-Item -ItemType Directory -Force '" + filepath.Dir(dst) +
		"' | Out-Null; Copy-Item '" + backup + "' '" + dst + "' -Recurse -Force -ErrorAction Stop")
}

// rollbackToStore reinstalls the Store build and restores app data.
func rollbackToStore(backup string) error {
	err := runPS("winget install --id " + storeProductID +
		" --source msstore --accept-source-agreements --accept-package-agreements --force")
	if backup != "" {
		dst := appDataDir("Facebook.Muse_8xx8rvfyw5nnt")
		if _, serr := os.Stat(filepath.Join(dst, "LocalState")); serr != nil {
			_ = runPS("New-Item -ItemType Directory -Force '" + filepath.Dir(dst) +
				"' | Out-Null; Copy-Item '" + backup + "' '" + dst + "' -Recurse -Force")
		}
	}
	return err
}

func registerManifest(manifest string) error {
	return runPS("Add-AppxPackage -Register '" + strings.ReplaceAll(manifest, "'", "''") +
		"' -ForceApplicationShutdown -ForceUpdateFromAnyVersion -ErrorAction Stop")
}

func runPS(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// validatePackageManifest ensures the manifest at the copy root is a
// plain <Package> manifest, not a bundle layout.
func validatePackageManifest(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("loose copy manifest unreadable: %w", err)
	}
	var root struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("loose copy manifest invalid XML: %w", err)
	}
	if root.XMLName.Local != "Package" {
		return fmt.Errorf("loose copy manifest root is <%s>, not <Package>; refusing to register a bundle layout", root.XMLName.Local)
	}
	return nil
}
