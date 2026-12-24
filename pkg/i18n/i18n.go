// Package i18n holds the GUI string tables (English and Persian) and the
// persisted language choice. It is platform-neutral so its tests run
// anywhere; the Windows GUI glue (language detection, fonts, RTL layout)
// lives in cmd/muse-cleaner.
package i18n

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Lang is a GUI language.
type Lang string

const (
	EN Lang = "en"
	FA Lang = "fa"
)

// ParseLang maps a user/env/settings value to a Lang. Unknown values
// return EN and ok=false so callers can fall through to detection.
func ParseLang(s string) (Lang, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fa", "fa-ir", "fa_ir", "prs", "prs-af", "persian", "farsi":
		return FA, true
	case "en", "en-us", "en-gb", "english":
		return EN, true
	}
	return EN, false
}

// RTL reports whether the language lays out right-to-left.
func (l Lang) RTL() bool { return l == FA }

// Num formats an integer for display: Persian digits in Persian mode,
// Latin digits otherwise. Data such as IP addresses and version strings
// never goes through Num; they stay Latin in both modes.
func (l Lang) Num(n int) string {
	s := strconv.Itoa(n)
	if l != FA {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune('۰' + (r - '0'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Settings is the persisted GUI preference file
// (%LOCALAPPDATA%\MuseCleaner\settings.json on Windows).
type Settings struct {
	Lang string `json:"lang,omitempty"`
	// InternalProxy persists the beta "Muse internal proxy" switch.
	InternalProxy bool `json:"internal_proxy,omitempty"`
}

// LoadSettings reads settings.json from dir. A missing or unreadable file
// yields zero Settings, never an error: preferences must not block launch.
func LoadSettings(dir string) Settings {
	var st Settings
	if dir == "" {
		return st
	}
	data, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

// SaveSettings writes settings.json into dir (created if needed).
func SaveSettings(dir string, st Settings) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "settings.json"), append(data, '\n'), 0o644)
}

// Strings is one language's full GUI text set. Templates use %s for counts
// (formatted through Lang.Num) so Persian digits drop in cleanly.
type Strings struct {
	AppTitle string
	Subtitle string

	StateIdle        string
	StateWorking     string
	StateCelebrating string
	StateAttention   string

	StatusProxy    string
	StatusFirewall string
	StatusMuse     string

	StatusChecking string
	ProxyNotFound  string
	FwOff          string
	FwOn           string
	ExitPending    string

	BtnAutoFix      string
	BtnDoctor       string
	BtnVerify       string
	BtnPatch        string
	BtnCleanCache   string
	BtnCleanSession string
	BtnRollback     string
	BtnReport       string

	// Beta: internal proxy switch + update button.
	InternalProxy      string
	InternalProxySub   string
	InternalProxyReady string
	BtnUpdate          string
	BtnPing            string
	BtnStop            string
	PingChecking       string
	PingResult         string // %s = milliseconds
	PingFailed         string
	Stopped            string
	TrayTip            string
	TrayRestore        string
	TrayExit           string
	UpdateChecking     string
	UpdateNone         string
	UpdateAvailable    string
	UpdateFailed       string

	ProgressTitle string
	CopyLog       string
	LogCopied     string
	FooterNote    string

	LinkStar     string
	LinkDonate   string
	LinkTelegram string
	LinkX        string
	LinkWebsite  string

	VerdictReady        string
	VerdictWorking      string
	VerdictCloseBlocked string

	// Multi-section AutoFix verdict labels (pkg/verdict).
	SectionConnection string
	SectionGates      string
	SectionEnv        string
	SectionFence      string
	SectionAdmission  string
	StatusOK          string
	StatusFail        string
	StatusUnknown     string
	StatusNA          string

	StepClose       string
	StepRepairGates string
	StepDetectProxy string
	StepDoctor      string
	StepExitGuard   string
	StepApplyProxy  string
	StepFence       string
	StepSync        string
	StepRestart     string
	StepVerify      string

	DoctorPackage   string
	DoctorEndpoints string
	DoctorVM        string

	VerifyExit  string
	VerifyAudit string

	PatchLocate string
	PatchApply  string
	PatchVerify string

	CleanClose       string
	CleanBackupState string
	CleanState       string
	CleanBackupCache string
	CleanCache       string

	RollbackFirewall string
	RollbackProxy    string
	RollbackTZ       string

	DPackageNotFound string
	DSkippedNoProxy  string // %s = skipped count
	DOkCount         string // %s/%s = ok/total
	DFailedFirst     string // %s = failed count, %s = first failing URL
	DNotReported     string
	DNoProxy         string
	DLookupFailed    string
	DAuditError      string
	DBypass          string // %s = bypass count
	DNoBypass        string // %s = proxied count
	DNoConns         string
	DNotFound        string
	DApplyFailed     string
	DMethods         string // %s = methods, %s = files
	DFullSet         string
	DSetIncomplete   string
	DTreeClosed      string
	DCleanFailed     string
	DZipped          string
	DSkipped         string // %s = skipped count
	DPaths           string // %s = path count
	DZipFirst        string
	DLoginPreserved  string
	DPartFailed      string // %s = part name (data, stays English)

	VDoctorNoPackage  string
	VDoctorSkipped    string
	VDoctorOK         string
	VDoctorFail       string
	VVerifyNoProxy    string
	VVerifyLookup     string
	VVerifyMarket     string
	VVerifyAudit      string
	VVerifyBypass     string
	VAllGood          string
	VAllGoodTUN       string
	VNoConns          string
	VPatchFailed      string // %s = raw error (stays English)
	VPatchOK          string
	VPatchIncomplete  string
	VCleanSessionFail string // %s = raw error
	VCleanCacheFail   string // %s = raw error
	VCleanIncomplete  string // %s = skipped count
	VSessionCleaned   string
	// VSessionCleanedBackup: %s = backup dir; names the restore path.
	VSessionCleanedBackup string
	VCleanConfirmTitle    string
	VCleanConfirmBody     string
	VCleanCancelled       string
	VCacheCleaned         string
	VRollbackErrors       string
	VRolledBack           string
	VAutoFixStopped       string // %s = raw error
	VFullLog              string // %s = log path
	VReportPrefix         string // %s = finding
	VReportCopied         string
	VReportSaved          string // %s = saved path
	VNoConnsYet           string

	// AutoFixVerdicts maps the exact English verdicts runAutoFix returns
	// to this language. English maps each verdict to itself.
	AutoFixVerdicts map[string]string
}

// For returns the string table for a language.
func For(l Lang) Strings {
	if l == FA {
		return fa
	}
	return en
}
