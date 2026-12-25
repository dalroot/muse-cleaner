package win32

import (
	"bytes"
	"testing"
)

// Scratch-key round trip: proves raw type/bytes preservation (including
// REG_MULTI_SZ and absence) without touching real globalization keys.
func TestRegValueRoundTripScratchKey(t *testing.T) {
	const key = `Software\MuseCleanerRegionTest`
	defer DeleteRegValue(HKCU, key, "Languages")
	defer DeleteRegValue(HKCU, key, "LocaleName")

	if v, err := ReadValue(HKCU, key, "Languages"); err != nil || v.Present {
		t.Fatalf("absent read = %+v, %v", v, err)
	}
	langs, err := EncodeRegMultiString([]string{"en-US", "fa"})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteValue(HKCU, key, "Languages", RegMultiSZ, langs); err != nil {
		t.Fatal(err)
	}
	got, err := ReadValue(HKCU, key, "Languages")
	if err != nil || !got.Present || got.Type != RegMultiSZ || !bytes.Equal(got.Data, langs) {
		t.Fatalf("multi read-back = %+v, %v", got, err)
	}
	if items := DecodeRegMultiString(got.Data); len(items) != 2 || items[1] != "fa" {
		t.Fatalf("decoded = %v", items)
	}
	if err := DeleteRegValue(HKCU, key, "Languages"); err != nil {
		t.Fatal(err)
	}
	if v, _ := ReadValue(HKCU, key, "Languages"); v.Present {
		t.Fatal("value still present after delete")
	}
	// LocaleInfoEx against the real OS.
	if v, ok := LocaleInfoEx("en-GB", 0x0000005B); !ok || v != "242" {
		t.Fatalf("en-GB GeoID = %q ok=%v, want 242", v, ok)
	}
	if _, ok := LocaleInfoEx("xx-YY", 0x0000005B); ok {
		t.Fatal("bogus locale must not resolve")
	}
}

func TestCreateKeyPoliciesWebView2NonAdmin(t *testing.T) {
	k, err := CreateKey(HKCU, `SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments`)
	if err != nil {
		t.Fatalf("CreateKey WebView2 policy failed: %v", err)
	}
	k.Close()
}
