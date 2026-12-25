package envsync

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// Globalization sync: everything Muse actually reads for region/language
// hints, proven by REA call-graph inspection of Muse.Auth.dll and
// Muse.Root.dll (see LIVING-LOG-fa.md, region-hint section):
//
//   - NativeAuthContactClassifier.RegionHint(CultureInfo) falls back to
//     CultureInfo.CurrentCulture.Name -> RegionInfo -> two-letter region.
//     NativeAuthFlowFactory passes a null region, so CurrentCulture (the
//     user format locale, HKCU\Control Panel\International\LocaleName)
//     IS the region hint. GeoID and keyboard layouts are not inputs.
//   - AuthHostInfo.UserAgentLocale uses CurrentUICulture language plus
//     Region(CurrentCulture) ?? Region(CurrentUICulture) ?? "US".
//   - Muse.AcceptLanguages.Current uses the app locale setting,
//     CurrentUICulture.Name, and GlobalizationPreferences.Languages
//     (HKCU\Control Panel\International\User Profile\Languages).
//   - Muse.Program.ApplyLanguage only overrides the UI culture when the
//     in-app ui_language setting names a shipped culture; otherwise the
//     Windows language list decides.
//
// So syncing LocaleName alone leaves e.g. "fa" in the language list and
// Accept-Language. This module syncs, atomically with exact backup:
// format locale + format values, GeoID/Geo name, the user language list
// and PreferredUILanguages. Keyboard layouts are deliberately untouched:
// no evidence Muse reads them, and changing them is user-hostile.

const (
	intlUserProfileKey = `Control Panel\International\User Profile`
	desktopKey         = `Control Panel\Desktop`
)

// regAssignment is one planned registry write with its exact payload.
type regAssignment struct {
	Key  string
	Name string
	Type uint32
	Data []byte
}

// regStore abstracts registry access so apply/rollback logic is unit
// testable with a fake store (including injected mid-apply failures).
type regStore interface {
	Read(key, name string) (win32.RegValue, error)
	Write(key, name string, typ uint32, data []byte) error
	Delete(key, name string) error
}

type hkcuStore struct{}

func (hkcuStore) Read(key, name string) (win32.RegValue, error) {
	return win32.ReadValue(win32.HKCU, key, name)
}
func (hkcuStore) Write(key, name string, typ uint32, data []byte) error {
	return win32.WriteValue(win32.HKCU, key, name, typ, data)
}
func (hkcuStore) Delete(key, name string) error {
	return win32.DeleteRegValue(win32.HKCU, key, name)
}

var localePattern = regexp.MustCompile(`^[a-z]{2,3}-[A-Z]{2}$`)

// validateGeoProfile is fail-closed: an incomplete or inconsistent
// profile must never partially sync. Previously an unknown GeoID was
// silently skipped; that left a contradicting region in place.
func validateGeoProfile(geo *GeoProfile) error {
	if geo == nil {
		return fmt.Errorf("nil geo profile")
	}
	if strings.TrimSpace(geo.WindowsTimezone) == "" {
		return fmt.Errorf("geo profile has no windows timezone (country %q)", geo.CountryCode)
	}
	if !localePattern.MatchString(geo.Locale) {
		return fmt.Errorf("geo profile locale %q is not a language-REGION tag", geo.Locale)
	}
	cc := strings.ToUpper(strings.TrimSpace(geo.CountryCode))
	if len(cc) != 2 {
		return fmt.Errorf("geo profile country code %q is not two letters", geo.CountryCode)
	}
	if region := geo.Locale[strings.LastIndex(geo.Locale, "-")+1:]; region != cc {
		return fmt.Errorf("locale %q region does not match exit country %q", geo.Locale, cc)
	}
	if geo.GeoID <= 0 {
		return fmt.Errorf("geo profile has no GeoID for %q; refusing partial sync", cc)
	}
	return nil
}

// formatValues maps HKCU\Control Panel\International value names to the
// LOCALE_* type that yields the target locale's own value via
// GetLocaleInfoEx, so no hand-maintained format table can drift.
var formatValues = []struct {
	name   string
	lctype uint32
}{
	{"Locale", 0x00000001},         // LOCALE_ILANGUAGE (LCID, hex string in registry)
	{"sLanguage", 0x00000003},      // LOCALE_SABBREVLANGNAME
	{"sCountry", 0x00000006},       // LOCALE_SCOUNTRY
	{"iCountry", 0x00000005},       // LOCALE_ICOUNTRY
	{"sList", 0x0000000C},          // LOCALE_SLIST
	{"iMeasure", 0x0000000D},       // LOCALE_IMEASURE
	{"sDecimal", 0x0000000E},       // LOCALE_SDECIMAL
	{"sThousand", 0x0000000F},      // LOCALE_STHOUSAND
	{"sGrouping", 0x00000010},      // LOCALE_SGROUPING
	{"iDigits", 0x00000011},        // LOCALE_IDIGITS
	{"iLZero", 0x00000012},         // LOCALE_ILZERO
	{"sNativeDigits", 0x00000013},  // LOCALE_SNATIVEDIGITS
	{"sCurrency", 0x00000014},      // LOCALE_SCURRENCY
	{"sMonDecimalSep", 0x00000016}, // LOCALE_SMONDECIMALSEP
	{"sMonThousandSep", 0x00000017},
	{"sMonGrouping", 0x00000018},
	{"iCurrDigits", 0x00000019},
	{"iCurrency", 0x0000001B},
	{"iNegCurr", 0x0000001C},
	{"sDate", 0x0000001D},      // LOCALE_SDATE
	{"sTime", 0x0000001E},      // LOCALE_STIME
	{"sShortDate", 0x0000001F}, // LOCALE_SSHORTDATE
	{"sLongDate", 0x00000020},  // LOCALE_SLONGDATE
	{"iDate", 0x00000021},
	{"iTime", 0x00000023},
	{"iTLZero", 0x00000025},
	{"s1159", 0x00000028},
	{"s2359", 0x00000029},
	{"sPositiveSign", 0x00000050},
	{"sNegativeSign", 0x00000051},
	{"sTimeFormat", 0x00001003},
	{"iTimePrefix", 0x00001005},
	{"sYearMonth", 0x00001006},
	{"iCalendarType", 0x00001009},
	{"iPaperSize", 0x0000100A},
	{"iFirstDayOfWeek", 0x0000100C},
	{"iFirstWeekOfYear", 0x0000100D},
	{"iNegNumber", 0x00001010},
}

// localeInfoFunc resolves one LOCALE_* value; injectable for tests.
type localeInfoFunc func(locale string, lctype uint32) (string, bool)

// buildGlobalizationPlan returns every registry write needed to make the
// user globalization state match geo. Any value the OS cannot resolve is
// an error (fail-closed), never a silent skip.
func buildGlobalizationPlan(geo *GeoProfile, info localeInfoFunc) ([]regAssignment, error) {
	if err := validateGeoProfile(geo); err != nil {
		return nil, err
	}
	if info == nil {
		info = win32.LocaleInfoEx
	}
	var plan []regAssignment
	addString := func(key, name, value string) error {
		data, err := win32.EncodeRegString(value)
		if err != nil {
			return err
		}
		plan = append(plan, regAssignment{Key: key, Name: name, Type: win32.RegSZ, Data: data})
		return nil
	}
	// CurrentCulture: format locale name first.
	if err := addString(intlKey, "LocaleName", geo.Locale); err != nil {
		return nil, err
	}
	for _, fv := range formatValues {
		v, ok := info(geo.Locale, fv.lctype)
		if !ok {
			return nil, fmt.Errorf("GetLocaleInfoEx(%q, 0x%x) failed for %s; refusing partial sync", geo.Locale, fv.lctype, fv.name)
		}
		if fv.name == "Locale" {
			// GetLocaleInfoEx(LOCALE_ILANGUAGE) returns a hexadecimal LCID
			// string (e.g. "0809" for en-GB, "0c07" for de-AT); registry
			// stores it zero-padded to 8 hex digits.
			lcid, err := strconv.ParseUint(strings.TrimSpace(v), 16, 32)
			if err != nil {
				return nil, fmt.Errorf("locale LCID %q unparsable: %w", v, err)
			}
			v = fmt.Sprintf("%08x", lcid)
		}
		if err := addString(intlKey, fv.name, v); err != nil {
			return nil, err
		}
	}
	// Geo: Nation (GeoID) + Name (country code, Windows 11).
	if err := addString(geoKey, "Nation", strconv.Itoa(geo.GeoID)); err != nil {
		return nil, err
	}
	if err := addString(geoKey, "Name", strings.ToUpper(geo.CountryCode)); err != nil {
		return nil, err
	}
	// Language list + preferred UI languages: exactly the target locale,
	// so no previous language (e.g. fa) leaks into Accept-Language or
	// CurrentUICulture. Keyboard layouts stay untouched.
	for _, target := range []struct{ key, name string }{
		{intlUserProfileKey, "Languages"},
		{desktopKey, "PreferredUILanguages"},
	} {
		data, err := win32.EncodeRegMultiString([]string{geo.Locale})
		if err != nil {
			return nil, err
		}
		plan = append(plan, regAssignment{Key: target.key, Name: target.name, Type: win32.RegMultiSZ, Data: data})
	}
	return plan, nil
}

// regValueBackup is the exact pre-apply state of one value.
type regValueBackup struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Type    uint32 `json:"type,omitempty"`
	Data    []byte `json:"data,omitempty"`
}

func snapshotAssignments(store regStore, plan []regAssignment) ([]regValueBackup, error) {
	out := make([]regValueBackup, 0, len(plan))
	for _, a := range plan {
		v, err := store.Read(a.Key, a.Name)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s\\%s: %w", a.Key, a.Name, err)
		}
		out = append(out, regValueBackup{Key: a.Key, Name: a.Name, Present: v.Present, Type: v.Type, Data: v.Data})
	}
	return out, nil
}

// restoreValues writes backups back exactly (delete when previously
// absent), in reverse order, and verifies each read-back.
func restoreValues(store regStore, backups []regValueBackup) error {
	var errs []string
	for i := len(backups) - 1; i >= 0; i-- {
		b := backups[i]
		var err error
		if b.Present {
			err = store.Write(b.Key, b.Name, b.Type, b.Data)
		} else {
			err = store.Delete(b.Key, b.Name)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s\\%s: %v", b.Key, b.Name, err))
			continue
		}
		got, rerr := store.Read(b.Key, b.Name)
		if rerr != nil {
			errs = append(errs, fmt.Sprintf("%s\\%s read-back: %v", b.Key, b.Name, rerr))
			continue
		}
		if got.Present != b.Present || (b.Present && (got.Type != b.Type || !bytes.Equal(got.Data, b.Data))) {
			errs = append(errs, fmt.Sprintf("%s\\%s read-back mismatch", b.Key, b.Name))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("restore incomplete: %s", strings.Join(errs, "; "))
	}
	return nil
}

// applyAssignments applies the whole plan and verifies every value by
// exact read-back. On any failure it rolls back to the snapshot; a
// rollback failure is reported together with the original error.
func applyAssignments(store regStore, plan []regAssignment, snapshot []regValueBackup) error {
	rollback := func(err error) error {
		if rerr := restoreValues(store, snapshot); rerr != nil {
			return fmt.Errorf("%w (rollback also failed: %v)", err, rerr)
		}
		return err
	}
	for _, a := range plan {
		if err := store.Write(a.Key, a.Name, a.Type, a.Data); err != nil {
			return rollback(fmt.Errorf("write %s\\%s: %w", a.Key, a.Name, err))
		}
	}
	for _, a := range plan {
		got, err := store.Read(a.Key, a.Name)
		if err != nil {
			return rollback(fmt.Errorf("read-back %s\\%s: %w", a.Key, a.Name, err))
		}
		if !got.Present || got.Type != a.Type || !bytes.Equal(got.Data, a.Data) {
			return rollback(fmt.Errorf("read-back %s\\%s mismatch (present=%v type=%d)", a.Key, a.Name, got.Present, got.Type))
		}
	}
	return nil
}
