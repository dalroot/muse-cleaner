package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePackageManifest(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "AppxManifest.xml")
	if err := os.WriteFile(good, []byte(`<?xml version="1.0"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Facebook.Muse"/></Package>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validatePackageManifest(good); err != nil {
		t.Fatalf("package manifest rejected: %v", err)
	}
	bundle := filepath.Join(dir, "bundle.xml")
	if err := os.WriteFile(bundle, []byte(`<?xml version="1.0"?><Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"></Bundle>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validatePackageManifest(bundle); err == nil {
		t.Fatal("bundle manifest accepted")
	}
	if err := validatePackageManifest(filepath.Join(dir, "missing.xml")); err == nil {
		t.Fatal("missing manifest accepted")
	}
}
