package envsync

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// GeoProfile holds the detected VPN exit IP geolocation and mapped Windows settings.
type GeoProfile struct {
	IP              string `json:"query"`
	Country         string `json:"country"`
	CountryCode     string `json:"countryCode"`
	IANATimezone    string `json:"timezone"`
	WindowsTimezone string `json:"windowsTimezone"`
	Locale          string `json:"locale"`
	GeoID           int    `json:"geoId"`
	Source          string `json:"source"`
	Consensus       bool   `json:"consensus"`
}

// Complete maps for every launched market (see markets.go). A country
// outside the allowlist, or an IANA zone not listed, resolves to empty
// values and the caller must stop with an explicit error — never a
// silent US fallback that would contradict the exit country.
var ianaToWindowsTZ = map[string]string{
	"America/New_York": "Eastern Standard Time", "America/Chicago": "Central Standard Time",
	"America/Denver": "Mountain Standard Time", "America/Los_Angeles": "Pacific Standard Time",
	"America/Toronto": "Eastern Standard Time", "America/Vancouver": "Pacific Standard Time",
	"America/Mexico_City": "Central Standard Time (Mexico)", "America/Sao_Paulo": "E. South America Standard Time",
	"Europe/London": "GMT Standard Time", "Europe/Dublin": "GMT Standard Time",
	"Europe/Berlin": "W. Europe Standard Time", "Europe/Amsterdam": "W. Europe Standard Time",
	"Europe/Paris": "Romance Standard Time", "Europe/Madrid": "Romance Standard Time",
	"Europe/Rome": "W. Europe Standard Time", "Europe/Zurich": "W. Europe Standard Time",
	"Europe/Vienna": "W. Europe Standard Time", "Europe/Stockholm": "W. Europe Standard Time",
	"Europe/Oslo": "W. Europe Standard Time", "Europe/Copenhagen": "Romance Standard Time",
	"Europe/Brussels": "Romance Standard Time", "Europe/Luxembourg": "W. Europe Standard Time",
	"Europe/Warsaw": "Central European Standard Time", "Europe/Prague": "Central Europe Standard Time",
	"Europe/Bratislava": "Central Europe Standard Time", "Europe/Budapest": "Central Europe Standard Time",
	"Europe/Ljubljana": "Central Europe Standard Time", "Europe/Zagreb": "Central Europe Standard Time",
	"Europe/Bucharest": "GTB Standard Time", "Europe/Athens": "GTB Standard Time",
	"Europe/Sofia": "FLE Standard Time", "Europe/Helsinki": "FLE Standard Time",
	"Europe/Tallinn": "FLE Standard Time", "Europe/Riga": "FLE Standard Time",
	"Europe/Vilnius": "FLE Standard Time", "Europe/Nicosia": "GTB Standard Time",
	"Europe/Lisbon": "GMT Standard Time", "Europe/Malta": "W. Europe Standard Time",
	"Europe/Vaduz": "W. Europe Standard Time", "Atlantic/Reykjavik": "Greenwich Standard Time",
	"Asia/Dubai": "Arabian Standard Time", "Asia/Riyadh": "Arab Standard Time",
	"Asia/Qatar": "Arab Standard Time", "Asia/Kuwait": "Arab Standard Time",
	"Asia/Bahrain": "Arab Standard Time", "Asia/Muscat": "Arabian Standard Time",
	"Asia/Jerusalem": "Israel Standard Time", "Asia/Kolkata": "India Standard Time",
	"Asia/Singapore": "Singapore Standard Time", "Asia/Tokyo": "Tokyo Standard Time",
	"Asia/Seoul": "Korea Standard Time", "Asia/Taipei": "Taipei Standard Time",
	"Asia/Hong_Kong":   "China Standard Time",
	"Australia/Sydney": "AUS Eastern Standard Time", "Australia/Perth": "W. Australia Standard Time",
	"Pacific/Auckland": "New Zealand Standard Time",
}

var countryToWindowsTZFallback = map[string]string{
	"US": "Eastern Standard Time", "CA": "Eastern Standard Time", "MX": "Central Standard Time (Mexico)",
	"BR": "E. South America Standard Time", "GB": "GMT Standard Time", "IE": "GMT Standard Time",
	"DE": "W. Europe Standard Time", "NL": "W. Europe Standard Time", "FR": "Romance Standard Time",
	"ES": "Romance Standard Time", "IT": "W. Europe Standard Time", "CH": "W. Europe Standard Time",
	"AT": "W. Europe Standard Time", "BE": "Romance Standard Time", "SE": "W. Europe Standard Time",
	"NO": "W. Europe Standard Time", "DK": "Romance Standard Time", "LU": "W. Europe Standard Time",
	"MT": "W. Europe Standard Time", "LI": "W. Europe Standard Time", "PL": "Central European Standard Time",
	"CZ": "Central Europe Standard Time", "SK": "Central Europe Standard Time", "HU": "Central Europe Standard Time",
	"SI": "Central Europe Standard Time", "HR": "Central Europe Standard Time", "RO": "GTB Standard Time",
	"GR": "GTB Standard Time", "CY": "GTB Standard Time", "BG": "FLE Standard Time",
	"FI": "FLE Standard Time", "EE": "FLE Standard Time", "LV": "FLE Standard Time",
	"LT": "FLE Standard Time", "PT": "GMT Standard Time", "IS": "Greenwich Standard Time",
	"AE": "Arabian Standard Time", "OM": "Arabian Standard Time", "SA": "Arab Standard Time",
	"QA": "Arab Standard Time", "KW": "Arab Standard Time", "BH": "Arab Standard Time",
	"IL": "Israel Standard Time", "IN": "India Standard Time", "SG": "Singapore Standard Time",
	"JP": "Tokyo Standard Time", "KR": "Korea Standard Time", "TW": "Taipei Standard Time",
	"HK": "China Standard Time", "AU": "AUS Eastern Standard Time", "NZ": "New Zealand Standard Time",
}

var countryToLocale = map[string]string{
	"US": "en-US", "CA": "en-CA", "MX": "es-MX", "BR": "pt-BR",
	"GB": "en-GB", "IE": "en-IE", "DE": "de-DE", "NL": "nl-NL",
	"FR": "fr-FR", "ES": "es-ES", "IT": "it-IT", "CH": "de-CH",
	"AT": "de-AT", "BE": "nl-BE", "SE": "sv-SE", "NO": "nb-NO",
	"DK": "da-DK", "LU": "fr-LU", "MT": "en-MT", "LI": "de-LI",
	"PL": "pl-PL", "CZ": "cs-CZ", "SK": "sk-SK", "HU": "hu-HU",
	"SI": "sl-SI", "HR": "hr-HR", "RO": "ro-RO", "GR": "el-GR",
	"CY": "el-CY", "BG": "bg-BG", "FI": "fi-FI", "EE": "et-EE",
	"LV": "lv-LV", "LT": "lt-LT", "PT": "pt-PT", "IS": "is-IS",
	"AE": "ar-AE", "OM": "ar-OM", "SA": "ar-SA", "QA": "ar-QA",
	"KW": "ar-KW", "BH": "ar-BH", "IL": "he-IL", "IN": "en-IN",
	"SG": "en-SG", "JP": "ja-JP", "KR": "ko-KR", "TW": "zh-TW",
	"HK": "zh-HK", "AU": "en-AU", "NZ": "en-NZ",
}

// MapTimezoneAndLocale resolves a Windows timezone ID and BCP-47 locale
// from IANA TZ + country code. Unknown inputs resolve to empty strings;
// the caller must treat that as an explicit error, never guess.
func MapTimezoneAndLocale(ianaTZ, countryCode string) (winTZ, locale string) {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if tz, ok := ianaToWindowsTZ[strings.TrimSpace(ianaTZ)]; ok {
		winTZ = tz
	} else if tz, ok := countryToWindowsTZFallback[cc]; ok {
		winTZ = tz
	}
	locale = countryToLocale[cc]
	return winTZ, locale
}

// GeoIDFor resolves the Windows GEOID from the country's locale through
// the OS (GetLocaleInfoEx LOCALE_IGEOID), so no hand-maintained ID table
// can drift. Returns 0 when the country is unmapped.
func GeoIDFor(countryCode string) int {
	locale := countryToLocale[strings.ToUpper(strings.TrimSpace(countryCode))]
	if locale == "" {
		return 0
	}
	return win32.GeoIDForLocale(locale)
}

// geoCacheTTL bounds how long a geo result may be reused. The exit can
// flip provider-side at any time, so a process-lifetime cache can keep
// asserting a country the traffic no longer exits from.
const geoCacheTTL = 60 * time.Second

type geoCacheEntry struct {
	geo *GeoProfile
	at  time.Time
}

var (
	geoMu    sync.Mutex
	geoCache = map[string]geoCacheEntry{}
)

// geoSource is one HTTPS geo lookup endpoint. Both sources are queried
// through the same transport and must agree on the country; a single
// source answering is accepted but marked non-consensus, and a country
// disagreement is an error, never a coin flip.
type geoSource struct {
	name string
	url  string
}

var geoSources = []geoSource{
	{"ipapi.co", "https://ipapi.co/json/"},
	{"ipwho.is", "https://ipwho.is/"},
}

type rawGeo struct {
	source      string
	ip          string
	country     string
	countryCode string
	timezone    string
}

// DetectExitGeo queries HTTPS geo sources through the given proxyURL and
// requires country consensus when both answer. It is fail-closed: an empty
// or invalid proxyURL is an error, never a direct lookup from the real IP.
// Results are cached per proxyURL for geoCacheTTL.
func DetectExitGeo(proxyURL string) (*GeoProfile, error) {
	transport, err := proxy.HTTPTransportForProxy(proxyURL)
	if err != nil {
		return nil, err
	}
	return detectExitGeo(proxyURL, transport)
}

// DetectExitGeoDirect queries the geo sources directly, without a proxy.
// Only for explicit --allow-direct opt-ins; the lookup leaves from the
// real IP.
func DetectExitGeoDirect() (*GeoProfile, error) {
	return detectExitGeo("", proxy.DirectTransport())
}

func detectExitGeo(cacheKey string, transport *http.Transport) (*GeoProfile, error) {
	geoMu.Lock()
	if cached, ok := geoCache[cacheKey]; ok && time.Since(cached.at) < geoCacheTTL {
		geoMu.Unlock()
		return cached.geo, nil
	}
	geoMu.Unlock()

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
	}
	var results []*rawGeo
	var errs []string
	for _, src := range geoSources {
		raw, err := queryGeoSource(client, src)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", src.name, err))
			continue
		}
		results = append(results, raw)
	}
	geo, err := mergeGeoResults(results)
	if err != nil {
		if len(errs) > 0 {
			return nil, fmt.Errorf("%w (source errors: %s)", err, strings.Join(errs, "; "))
		}
		return nil, err
	}
	geoMu.Lock()
	geoCache[cacheKey] = geoCacheEntry{geo: geo, at: time.Now()}
	geoMu.Unlock()
	return geo, nil
}

func queryGeoSource(client *http.Client, src geoSource) (*rawGeo, error) {
	req, err := http.NewRequest(http.MethodGet, src.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "MuseCleaner/0.6")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	switch src.name {
	case "ipapi.co":
		var raw struct {
			IP          string `json:"ip"`
			CountryName string `json:"country_name"`
			CountryCode string `json:"country_code"`
			Timezone    string `json:"timezone"`
			Error       bool   `json:"error"`
			Reason      string `json:"reason"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, err
		}
		if raw.Error || raw.CountryCode == "" {
			return nil, fmt.Errorf("lookup failed: %s", raw.Reason)
		}
		return &rawGeo{source: src.name, ip: raw.IP, country: raw.CountryName, countryCode: raw.CountryCode, timezone: raw.Timezone}, nil
	case "ipwho.is":
		var raw struct {
			IP          string `json:"ip"`
			Success     bool   `json:"success"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			Timezone    struct {
				ID string `json:"id"`
			} `json:"timezone"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, err
		}
		if !raw.Success || raw.CountryCode == "" {
			return nil, fmt.Errorf("lookup failed")
		}
		return &rawGeo{source: src.name, ip: raw.IP, country: raw.Country, countryCode: raw.CountryCode, timezone: raw.Timezone.ID}, nil
	default:
		return nil, fmt.Errorf("unknown geo source %q", src.name)
	}
}

// mergeGeoResults builds the profile from the answering sources. Two
// answers must agree on the country code; disagreement means the exit is
// ambiguous (split routing or a flipping pool) and is an error.
func mergeGeoResults(results []*rawGeo) (*GeoProfile, error) {
	if len(results) == 0 {
		return nil, fmt.Errorf("geo lookup failed on all sources")
	}
	first := results[0]
	for _, other := range results[1:] {
		if !strings.EqualFold(other.countryCode, first.countryCode) {
			return nil, fmt.Errorf("geo sources disagree on exit country: %s says %s (%s), %s says %s (%s)",
				first.source, first.countryCode, first.ip, other.source, other.countryCode, other.ip)
		}
	}
	winTZ, locale := MapTimezoneAndLocale(first.timezone, first.countryCode)
	sources := make([]string, len(results))
	for i, r := range results {
		sources[i] = r.source
	}
	return &GeoProfile{
		IP:              first.ip,
		Country:         first.country,
		CountryCode:     strings.ToUpper(first.countryCode),
		IANATimezone:    first.timezone,
		WindowsTimezone: winTZ,
		Locale:          locale,
		GeoID:           GeoIDFor(first.countryCode),
		Source:          strings.Join(sources, "+"),
		Consensus:       len(results) > 1,
	}, nil
}

// ProbeMetaThroughProxy verifies every critical Meta endpoint is
// reachable through the active proxy itself, catching split-tunneling
// and exits where muse.ai answers but the activation/admission hosts
// time out — the exact state that leaves a locked account stuck on
// the last onboarding step. Any HTTP response counts as reachable;
// only a transport error fails, and the failing host is named.
var metaProbeHosts = []string{
	"muse.ai",
	"auth.meta.com",
	"agent.meta.ai",
	"hatch-api.meta.ai",
}

func ProbeMetaThroughProxy(proxyURL string) error {
	transport, err := proxy.HTTPTransportForProxy(proxyURL)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	errs := make([]error, len(metaProbeHosts))
	var wg sync.WaitGroup
	for i, host := range metaProbeHosts {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodHead, "https://"+host, nil)
			if err != nil {
				errs[i] = err
				return
			}
			req.Header.Set("User-Agent", "MuseCleaner/0.6")
			resp, err := client.Do(req)
			if err != nil {
				errs[i] = fmt.Errorf("%s unreachable through the proxy (possible split-tunneling or blocked exit): %w", host, err)
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}(i, host)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// --- Native timezone / locale / GeoID ---

const intlKey = `Control Panel\International`
const geoKey = `Control Panel\International\Geo`

// CurrentWindowsTimezone returns the active Windows timezone ID.
func CurrentWindowsTimezone() (string, error) {
	return win32.CurrentTimeZoneID()
}

// SetWindowsTimezone changes the system timezone natively
// (SetTimeZoneInformation). Requires elevation; on failure it retries
// through an elevated helper invocation of this program.
func SetWindowsTimezone(winTZ string) error {
	if strings.TrimSpace(winTZ) == "" {
		return fmt.Errorf("empty windows timezone")
	}
	if cur, err := CurrentWindowsTimezone(); err == nil && strings.EqualFold(strings.TrimSpace(cur), strings.TrimSpace(winTZ)) {
		return nil
	}
	if err := win32.SetTimeZoneID(winTZ); err == nil {
		return nil
	} else if win32.IsElevated() {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	code, err := win32.RunElevated(self, "env", "settz", winTZ)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("elevated timezone set exited with code %d", code)
	}
	return nil
}

// CurrentUserLocale returns HKCU LocaleName.
func CurrentUserLocale() string {
	v, _ := win32.ReadRegString(win32.HKCU, intlKey, "LocaleName")
	return v
}

// SetWindowsUserLocale updates HKCU LocaleName so new WinRT/WebView2 apps see it.
func SetWindowsUserLocale(locale string) error {
	if strings.TrimSpace(locale) == "" {
		return fmt.Errorf("empty locale")
	}
	return win32.WriteRegString(win32.HKCU, intlKey, "LocaleName", locale)
}

// CurrentGeoID returns the current Geo Nation value.
func CurrentGeoID() string {
	v, _ := win32.ReadRegString(win32.HKCU, geoKey, "Nation")
	return v
}

// SetGeoID sets the user GeoID natively and in the registry.
func SetGeoID(geoid int) error {
	if geoid <= 0 {
		return fmt.Errorf("invalid GeoID %d", geoid)
	}
	if err := win32.SetUserGeoID(geoid); err != nil {
		return err
	}
	return win32.WriteRegString(win32.HKCU, geoKey, "Nation", fmt.Sprintf("%d", geoid))
}

// --- Atomic environment apply with backup/restore ---

// EnvBackup is the pre-cleaner environment state. Version 2 adds the
// exact registry values (type+bytes, including absence) for the full
// globalization sync; version 1 files (timezone/locale/GeoID only) are
// upgraded on first apply by capturing the values the old code never
// touched (language list, formats, preferred UI languages), which are
// therefore still the user's originals.
type EnvBackup struct {
	Version  int              `json:"version,omitempty"`
	Timezone string           `json:"timezone"`
	Locale   string           `json:"locale"`
	GeoID    string           `json:"geoId"`
	Values   []regValueBackup `json:"values,omitempty"`
	// Version 3 per-apply journal fields (see journal.go).
	AppliedValues   []regValueBackup `json:"appliedValues,omitempty"`
	AppliedTimezone string           `json:"appliedTimezone,omitempty"`
	AppliedAt       string           `json:"appliedAt,omitempty"`
	Restored        bool             `json:"restored,omitempty"`
}

func envBackupPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, "Muse-Backups")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, "env-backup.json"), nil
}

// writeEnvBackup persists the backup atomically (temp file + rename) so
// a crash cannot leave a truncated backup that restore would trust.
func writeEnvBackup(path string, b EnvBackup) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readEnvBackup(path string) (EnvBackup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return EnvBackup{}, err
	}
	var b EnvBackup
	if err := json.Unmarshal(data, &b); err != nil {
		return EnvBackup{}, fmt.Errorf("env backup corrupt: %w", err)
	}
	return b, nil
}

// ApplyEnvSettings atomically syncs timezone and the full user
// globalization state (format locale + formats, GeoID/Geo name, user
// language list, preferred UI languages) to geo. It is fail-closed: an
// incomplete profile, an unresolvable locale value, or a backup that
// cannot be written aborts before any mutation; any later failure
// rolls every value back exactly and verifies the rollback.
func ApplyEnvSettings(geo *GeoProfile) error {
	plan, err := buildGlobalizationPlan(geo, nil)
	if err != nil {
		return err
	}
	store := hkcuStore{}
	snapshot, err := snapshotAssignments(store, plan)
	if err != nil {
		return err
	}
	prevTZ, err := CurrentWindowsTimezone()
	if err != nil {
		return fmt.Errorf("read current timezone: %w", err)
	}
	// Fresh per-apply journal before any mutation (journal.go).
	preState, preTZ, err := writeApplyJournal(store, plan, geo, snapshot, prevTZ)
	if err != nil {
		return fmt.Errorf("env journal: %w", err)
	}
	// Rollback of a failed apply returns to the journal pre-state, which
	// may predate an earlier still-applied sync.
	snapshot, prevTZ = preState, preTZ
	rollback := func(err error) error {
		var parts []string
		if rerr := restoreValues(store, snapshot); rerr != nil {
			parts = append(parts, rerr.Error())
		}
		if prevTZ != "" && prevTZ != geo.WindowsTimezone {
			if rerr := SetWindowsTimezone(prevTZ); rerr != nil {
				parts = append(parts, "timezone: "+rerr.Error())
			}
		}
		if len(parts) > 0 {
			return fmt.Errorf("%w (rollback also failed: %s)", err, strings.Join(parts, "; "))
		}
		_ = invalidateEnvJournal()
		return err
	}
	if err := SetWindowsTimezone(geo.WindowsTimezone); err != nil {
		return rollback(fmt.Errorf("timezone: %w", err))
	}
	// Native GeoID setter first (also writes Nation), then the exact
	// registry plan (which rewrites Nation/Name identically).
	if err := win32.SetUserGeoID(geo.GeoID); err != nil {
		return rollback(fmt.Errorf("geoid: %w", err))
	}
	if err := applyAssignments(store, plan, snapshot); err != nil {
		return rollback(err)
	}
	if tz, err := CurrentWindowsTimezone(); err != nil || tz != geo.WindowsTimezone {
		return rollback(fmt.Errorf("timezone read-back %q (err=%v), want %q", tz, err, geo.WindowsTimezone))
	}
	win32.BroadcastIntlChange()
	win32.BroadcastSettingChange()
	return nil
}

func restoreEnv(b EnvBackup) error {
	var errs []string
	if len(b.Values) > 0 {
		if err := restoreValues(hkcuStore{}, b.Values); err != nil {
			errs = append(errs, err.Error())
		}
		// Re-assert the native GeoID from the restored Nation value.
		for _, v := range b.Values {
			if v.Key == geoKey && v.Name == "Nation" && v.Present {
				if id, err := strconv.Atoi(decodeRegString(v.Data)); err == nil && id > 0 {
					if err := win32.SetUserGeoID(id); err != nil {
						errs = append(errs, "geoid: "+err.Error())
					}
				}
			}
		}
	} else {
		// Version 1 backup: only the three legacy fields exist.
		if b.Locale != "" {
			if err := SetWindowsUserLocale(b.Locale); err != nil {
				errs = append(errs, "locale: "+err.Error())
			}
		}
		if b.GeoID != "" {
			if id, err := strconv.Atoi(b.GeoID); err == nil && id > 0 {
				if err := SetGeoID(id); err != nil {
					errs = append(errs, "geoid: "+err.Error())
				}
			} else {
				errs = append(errs, fmt.Sprintf("geoid backup %q unparsable", b.GeoID))
			}
		}
	}
	if b.Timezone != "" {
		if err := SetWindowsTimezone(b.Timezone); err != nil {
			errs = append(errs, "timezone: "+err.Error())
		} else if tz, err := CurrentWindowsTimezone(); err != nil || tz != b.Timezone {
			errs = append(errs, fmt.Sprintf("timezone read-back %q, want %q", tz, b.Timezone))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("env restore incomplete: %s", strings.Join(errs, "; "))
	}
	win32.BroadcastIntlChange()
	win32.BroadcastSettingChange()
	return nil
}

// decodeRegString decodes a REG_SZ payload to a Go string.
func decodeRegString(data []byte) string {
	u16 := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c == 0 {
			break
		}
		u16 = append(u16, c)
	}
	return string(utf16.Decode(u16))
}

// RestoreEnvSettings restores timezone and globalization state from the
// backup file, exactly (including deleting values that were absent).
func RestoreEnvSettings() error {
	path, err := envBackupPath()
	if err != nil {
		return err
	}
	b, err := readEnvBackup(path)
	if err != nil {
		return fmt.Errorf("no env backup found: %w", err)
	}
	if b.Restored {
		return nil
	}
	if err := validateEnvBackup(b); err != nil {
		return err
	}
	if err := checkJournalStillApplied(hkcuStore{}, b); err != nil {
		return err
	}
	if err := restoreEnv(b); err != nil {
		return err
	}
	return invalidateEnvJournal()
}
