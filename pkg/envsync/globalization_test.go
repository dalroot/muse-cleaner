package envsync

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

func fakeLocaleInfo(locale string, lctype uint32) (string, bool) {
	if lctype == 0x00000001 { // LOCALE_ILANGUAGE hex LCID for en-GB
		return "0809", true
	}
	return fmt.Sprintf("v%x", lctype), true
}

func testGeo() *GeoProfile {
	return &GeoProfile{CountryCode: "GB", WindowsTimezone: "GMT Standard Time", Locale: "en-GB", GeoID: 242}
}

func TestBuildGlobalizationPlanCoversRegionInputs(t *testing.T) {
	plan, err := buildGlobalizationPlan(testGeo(), fakeLocaleInfo)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]regAssignment{}
	for _, a := range plan {
		byName[a.Key+"\\"+a.Name] = a
	}
	// CurrentCulture (region hint source) + formats.
	if a, ok := byName[intlKey+`\LocaleName`]; !ok || decodeRegString(a.Data) != "en-GB" {
		t.Fatalf("LocaleName assignment missing/wrong: %+v", a)
	}
	if a := byName[intlKey+`\Locale`]; decodeRegString(a.Data) != "00000809" {
		t.Fatalf("Locale LCID = %q, want 00000809", decodeRegString(a.Data))
	}
	if _, ok := byName[intlKey+`\sShortDate`]; !ok {
		t.Fatal("format values missing")
	}
	// Geo.
	if a := byName[geoKey+`\Nation`]; decodeRegString(a.Data) != "242" {
		t.Fatalf("Nation = %q", decodeRegString(a.Data))
	}
	if a := byName[geoKey+`\Name`]; decodeRegString(a.Data) != "GB" {
		t.Fatalf("Geo Name = %q", decodeRegString(a.Data))
	}
	// Language list + preferred UI languages: exactly [en-GB], no fa.
	for _, key := range []string{intlUserProfileKey + `\Languages`, desktopKey + `\PreferredUILanguages`} {
		a, ok := byName[key]
		if !ok {
			t.Fatalf("%s missing", key)
		}
		if a.Type != win32.RegMultiSZ {
			t.Fatalf("%s type %d, want REG_MULTI_SZ", key, a.Type)
		}
		if got := win32.DecodeRegMultiString(a.Data); len(got) != 1 || got[0] != "en-GB" {
			t.Fatalf("%s = %v, want [en-GB]", key, got)
		}
	}
	// Keyboard layouts must never be touched.
	for _, a := range plan {
		if strings.Contains(a.Key, "Keyboard") {
			t.Fatalf("keyboard key in plan: %s", a.Key)
		}
	}
}

func TestValidateGeoProfileFailClosed(t *testing.T) {
	cases := []*GeoProfile{
		nil,
		{CountryCode: "GB", Locale: "en-GB", GeoID: 242},                                       // no timezone
		{CountryCode: "GB", WindowsTimezone: "GMT Standard Time", Locale: "fa-IR", GeoID: 242}, // region mismatch
		{CountryCode: "GB", WindowsTimezone: "GMT Standard Time", Locale: "en-GB", GeoID: 0},   // unknown GeoID
		{CountryCode: "GBR", WindowsTimezone: "GMT Standard Time", Locale: "en-GB", GeoID: 242},
		{CountryCode: "GB", WindowsTimezone: "GMT Standard Time", Locale: "en", GeoID: 242},
	}
	for i, geo := range cases {
		if _, err := buildGlobalizationPlan(geo, fakeLocaleInfo); err == nil {
			t.Fatalf("case %d: expected fail-closed error", i)
		}
	}
	// Unresolvable locale value also fails closed.
	if _, err := buildGlobalizationPlan(testGeo(), func(string, uint32) (string, bool) { return "", false }); err == nil {
		t.Fatal("expected error when GetLocaleInfoEx fails")
	}
}

func TestBuildGlobalizationPlanHexLCID(t *testing.T) {
	geoAT := &GeoProfile{CountryCode: "AT", WindowsTimezone: "W. Europe Standard Time", Locale: "de-AT", GeoID: 14}
	plan, err := buildGlobalizationPlan(geoAT, func(locale string, lctype uint32) (string, bool) {
		if lctype == 0x00000001 {
			return "0c07", true
		}
		return fmt.Sprintf("v%x", lctype), true
	})
	if err != nil {
		t.Fatalf("de-AT hex LCID 0c07 failed: %v", err)
	}
	var gotLocale string
	for _, a := range plan {
		if a.Key == intlKey && a.Name == "Locale" {
			gotLocale = decodeRegString(a.Data)
			break
		}
	}
	if gotLocale != "00000c07" {
		t.Fatalf("Locale LCID = %q, want 00000c07", gotLocale)
	}

	// Non-hex LCID must fail closed.
	if _, err := buildGlobalizationPlan(geoAT, func(locale string, lctype uint32) (string, bool) {
		if lctype == 0x00000001 {
			return "zzzz", true
		}
		return fmt.Sprintf("v%x", lctype), true
	}); err == nil {
		t.Fatal("expected error for non-hex LCID")
	}
}

func TestBuildGlobalizationPlanRealOSHexLCID(t *testing.T) {
	geoAT := &GeoProfile{CountryCode: "AT", WindowsTimezone: "W. Europe Standard Time", Locale: "de-AT", GeoID: 14}
	plan, err := buildGlobalizationPlan(geoAT, nil)
	if err != nil {
		t.Fatalf("real OS buildGlobalizationPlan(de-AT) failed: %v", err)
	}
	for _, a := range plan {
		if a.Key == intlKey && a.Name == "Locale" {
			got := decodeRegString(a.Data)
			if got != "00000c07" {
				t.Fatalf("real OS de-AT Locale LCID = %q, want 00000c07", got)
			}
			return
		}
	}
	t.Fatal("Locale assignment missing from plan")
}

type fakeStore struct {
	values    map[string]win32.RegValue
	failAt    int // 1-based write count to fail; 0 = never
	writes    int
	corrupt   bool // read-back returns wrong bytes once after writes
	corrupted bool
}

func (f *fakeStore) key(k, n string) string { return k + "\\" + n }
func (f *fakeStore) Read(k, n string) (win32.RegValue, error) {
	v, ok := f.values[f.key(k, n)]
	if !ok {
		return win32.RegValue{}, nil
	}
	if f.corrupt && !f.corrupted && f.writes > 0 {
		f.corrupted = true
		v.Data = append([]byte(nil), v.Data...)
		if len(v.Data) > 0 {
			v.Data[0] ^= 0xFF
		}
	}
	return v, nil
}
func (f *fakeStore) Write(k, n string, typ uint32, data []byte) error {
	f.writes++
	if f.failAt > 0 && f.writes == f.failAt {
		return fmt.Errorf("injected write failure")
	}
	f.values[f.key(k, n)] = win32.RegValue{Present: true, Type: typ, Data: append([]byte(nil), data...)}
	return nil
}
func (f *fakeStore) Delete(k, n string) error {
	delete(f.values, f.key(k, n))
	return nil
}

func seedStore(t *testing.T, plan []regAssignment) *fakeStore {
	t.Helper()
	store := &fakeStore{values: map[string]win32.RegValue{}}
	// Pre-existing fa state on some values; others absent (must be
	// deleted again on rollback, not left behind).
	langs, _ := win32.EncodeRegMultiString([]string{"en-US", "fa"})
	store.values[intlUserProfileKey+`\Languages`] = win32.RegValue{Present: true, Type: win32.RegMultiSZ, Data: langs}
	loc, _ := win32.EncodeRegString("fa-IR")
	store.values[intlKey+`\LocaleName`] = win32.RegValue{Present: true, Type: win32.RegSZ, Data: loc}
	return store
}

func assertStoreEquals(t *testing.T, store *fakeStore, want map[string]win32.RegValue) {
	t.Helper()
	if len(store.values) != len(want) {
		t.Fatalf("store has %d values, want %d: %v", len(store.values), len(want), store.values)
	}
	for k, w := range want {
		got, ok := store.values[k]
		if !ok || got.Type != w.Type || !bytes.Equal(got.Data, w.Data) {
			t.Fatalf("value %s = %+v, want %+v", k, got, w)
		}
	}
}

func TestApplyAssignmentsRollbackExact(t *testing.T) {
	plan, err := buildGlobalizationPlan(testGeo(), fakeLocaleInfo)
	if err != nil {
		t.Fatal(err)
	}
	for _, failAt := range []int{1, 5, len(plan)} {
		store := seedStore(t, plan)
		orig := map[string]win32.RegValue{}
		for k, v := range store.values {
			orig[k] = v
		}
		snap, err := snapshotAssignments(store, plan)
		if err != nil {
			t.Fatal(err)
		}
		store.failAt = failAt
		if err := applyAssignments(store, plan, snap); err == nil {
			t.Fatalf("failAt=%d: expected error", failAt)
		}
		assertStoreEquals(t, store, orig)
	}
	// Read-back corruption also rolls back exactly.
	store := seedStore(t, plan)
	orig := map[string]win32.RegValue{}
	for k, v := range store.values {
		orig[k] = v
	}
	snap, _ := snapshotAssignments(store, plan)
	store.corrupt = true
	if err := applyAssignments(store, plan, snap); err == nil {
		t.Fatal("expected read-back mismatch error")
	}
	assertStoreEquals(t, store, orig)
}

func TestApplyAndRestoreAssignments(t *testing.T) {
	plan, err := buildGlobalizationPlan(testGeo(), fakeLocaleInfo)
	if err != nil {
		t.Fatal(err)
	}
	store := seedStore(t, plan)
	orig := map[string]win32.RegValue{}
	for k, v := range store.values {
		orig[k] = v
	}
	snap, _ := snapshotAssignments(store, plan)
	if err := applyAssignments(store, plan, snap); err != nil {
		t.Fatal(err)
	}
	langs := win32.DecodeRegMultiString(store.values[intlUserProfileKey+`\Languages`].Data)
	if len(langs) != 1 || langs[0] != "en-GB" {
		t.Fatalf("Languages after apply = %v", langs)
	}
	if err := restoreValues(store, snap); err != nil {
		t.Fatal(err)
	}
	assertStoreEquals(t, store, orig)
}
