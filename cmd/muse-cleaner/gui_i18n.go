package main

// GUI language glue: detection, the embedded Vazirmatn font, and the
// mappings that turn runAutoFix verdicts and support findings (both
// produced in English so the log and the copied report stay searchable)
// into the active GUI language. String tables live in pkg/i18n.

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"github.com/dalroot/muse-cleaner/pkg/i18n"
)

// Vazirmatn (SIL OFL 1.1, see fonts/OFL.txt) — the same family the site
// uses. Embedded so Persian rendering is identical on every Windows
// install instead of depending on local font fallback.
//
//go:embed fonts/Vazirmatn-Regular.ttf
var vazirRegular []byte

//go:embed fonts/Vazirmatn-Bold.ttf
var vazirBold []byte

var (
	guiLang    = i18n.EN
	guiStrings = i18n.For(i18n.EN)
)

// S returns the active string table.
func S() i18n.Strings { return guiStrings }

// rtl reports whether the GUI currently lays out right-to-left.
func rtl() bool { return guiLang.RTL() }

// num formats a count for display (Persian digits in Persian mode).
func num(n int) string { return guiLang.Num(n) }

// settingsDir is the per-user MuseCleaner folder (same home as the log).
func settingsDir() string { return filepath.Dir(runLogPath()) }

// initLang picks the GUI language: MUSECLEANER_LANG env override, then the
// saved preference, then the Windows UI language.
func initLang() {
	if l, ok := i18n.ParseLang(os.Getenv("MUSECLEANER_LANG")); ok {
		setLang(l)
		return
	}
	if l, ok := i18n.ParseLang(i18n.LoadSettings(settingsDir()).Lang); ok {
		setLang(l)
		return
	}
	setLang(detectUILang())
}

func setLang(l i18n.Lang) {
	guiLang = l
	guiStrings = i18n.For(l)
}

// detectUILang reads the Windows UI language; Persian (fa) and Dari (prs)
// both get the Persian GUI.
func detectUILang() i18n.Lang {
	id, _, _ := kernel32G.NewProc("GetUserDefaultUILanguage").Call()
	switch id & 0x3FF { // primary language
	case 0x29, 0x8C: // fa, prs
		return i18n.FA
	}
	return i18n.EN
}

// toggleLang flips EN <-> FA, persists the choice, and repaints with the
// new table and fonts. A running job keeps its already-set step labels;
// its later verdicts use the new language.
func (g *guiState) toggleLang() {
	if guiLang == i18n.FA {
		setLang(i18n.EN)
	} else {
		setLang(i18n.FA)
	}
	st := i18n.LoadSettings(settingsDir())
	st.Lang = string(guiLang)
	_ = i18n.SaveSettings(settingsDir(), st)
	g.buildFonts()
	g.mu.Lock()
	running := g.running
	if !running {
		g.verdict = S().VerdictReady
		g.verdictK = 0
		g.steps = defaultSteps()
		g.status = statusData{proxyText: S().StatusChecking, fwText: S().StatusChecking, exitText: S().StatusChecking}
	}
	g.mu.Unlock()
	g.invalidateAll()
	refreshStatusAsync()
}

// buttonLabel returns a button's label in the active language.
func buttonLabel(id int) string {
	switch id {
	case 0:
		return S().BtnAutoFix
	case 1:
		return S().BtnDoctor
	case 2:
		return S().BtnVerify
	case 3:
		return S().BtnPatch
	case 4:
		return S().BtnCleanCache
	case 5:
		return S().BtnCleanSession
	case 6:
		return S().BtnRollback
	case 7:
		return S().BtnReport
	}
	return ""
}

// linkLabel returns a footer link's label in the active language.
func linkLabel(i int) string {
	switch i {
	case 0:
		return S().LinkStar
	case 1:
		return S().LinkDonate
	case 2:
		return S().LinkTelegram
	case 3:
		return S().LinkX
	case 4:
		return S().LinkWebsite
	}
	return ""
}

// shortStepLabel trims AutoFix step labels for the compact card, in the
// active language. Keys are the English labels from autoFixSteps.
func shortStepLabel(l string) string {
	s := S()
	switch l {
	case "Step 0: close Muse and verify exit":
		return s.StepClose
	case "Repair gate patch (atomic)":
		return s.StepRepairGates
	case "Detect local proxy":
		return s.StepDetectProxy
	case "Doctor: Muse package and endpoints":
		return s.StepDoctor
	case "Exit guard: launched-market exit":
		return s.StepExitGuard
	case "Apply system proxy and user environment (atomic)":
		return s.StepApplyProxy
	case "Firewall fence: Muse may only use the local proxy (atomic)":
		return s.StepFence
	case "Sync timezone, locale and GeoID to the proxy exit (atomic)":
		return s.StepSync
	case "Restart Muse with proxy environment":
		return s.StepRestart
	case "Verify: exit and live connection audit":
		return s.StepVerify
	}
	return l
}

// localizeAutoFixVerdict maps a runAutoFix verdict to the active language.
// Unknown verdicts stay English: the log line a user pastes into support
// must match what the GUI showed.
func localizeAutoFixVerdict(v string) string {
	if s, ok := S().AutoFixVerdicts[v]; ok {
		return s
	}
	return v
}

// localizeFinding maps one support finding (report.go, English) to the
// active language for the verdict banner. The copied/saved report itself
// stays English.
func localizeFinding(s string) string {
	if !rtl() {
		return s
	}
	switch {
	case strings.HasPrefix(s, "Muse package not found:"):
		return "بستهٔ میوز پیدا نشد: اول میوز را نصب کن، بعد «اصلاح خودکار» را بزن."
	case strings.HasPrefix(s, "Endpoint "):
		if i := strings.Index(s, " failing ("); i > 0 {
			return fmt.Sprintf("نقطهٔ پایانی %s ناموفق است: خروجی VPN شاید مسدود یا جدا از تونل است.", s[len("Endpoint "):i])
		}
	case strings.HasPrefix(s, "WER fence is OFF:"):
		return "حصار WER خاموش است: گزارش خطای ویندوز می‌تواند کرش‌های میوز را مستقیم و بیرون از پروکسی بفرستد."
	case strings.HasPrefix(s, "No working local proxy and no TUN exit verified:"):
		return "پروکسی محلی سالمی نیست و خروجی TUN هم تأیید نشده: برنامهٔ VPN/پروکسی را روشن کن و «اصلاح خودکار» را بزن."
	case strings.HasPrefix(s, "No VPN/proxy detected at all:"):
		return "اصلاً VPN/پروکسی‌ای پیدا نشد: هیچ پروکسی محلی‌ای جواب نداد و آداپتور TUN هم بالا نیست."
	case strings.HasPrefix(s, "Exit country could not be verified;"):
		return "کشور خروجی تأیید نشد؛ اصلاح خودکار تا تأیید نشود میوز را اجرا نمی‌کند."
	case strings.HasPrefix(s, "VPN exit country "):
		if f := strings.Fields(s); len(f) > 3 {
			return fmt.Sprintf("کشور خروجی VPN (%s) جزو بازارهای عرضهٔ میوز نیست: کشور سرور را عوض کن و دوباره «اصلاح خودکار» را بزن.", f[3])
		}
	case strings.HasPrefix(s, "Meta is unreachable through the proxy while geo works:"):
		return "متا از راه پروکسی در دسترس نیست ولی موقعیت‌یابی کار می‌کند: تونل جداگانه یا مسدودی خروجی از سوی متا."
	case strings.HasPrefix(s, "Gate patch is not fully applied:"):
		return "پچ گیت کامل اعمال نشده: «پچ» (یا اصلاح خودکار) را روی نسخهٔ فعلی میوز اجرا کن."
	case strings.Contains(s, "Muse connection(s) bypass the proxy:"):
		if n, err := strconv.Atoi(strings.Fields(s)[0]); err == nil {
			return fmt.Sprintf("%s اتصال میوز از پروکسی رد نمی‌شود: «اصلاح خودکار» را بزن تا دوباره حصار کشیده شود.", num(n))
		}
	case strings.HasPrefix(s, "Muse has UDP sockets (WebRTC voice):"):
		return "میوز سوکت UDP دارد (صدای WebRTC): UDP به VPN حالت TUN نیاز دارد؛ پروکسی محلی نمی‌تواند آن را ببرد."
	case strings.HasPrefix(s, "No problem found by the automatic checks."):
		return "بررسی‌های خودکار مشکلی پیدا نکردند. اگر میوز باز هم راه نمی‌دهد، گیت احتمالاً سمت حساب است (کشور/سابقهٔ حساب، سن یا تأیید پرداخت) یا بازهٔ آی‌پی خروجی را متا رد می‌کند؛ کشور یا سرور دیگری را امتحان کن."
	}
	return s
}

// --- embedded Persian font (GDI+ private font collection) ---

var (
	gdipNewPrivateColl  = gdiplus.NewProc("GdipNewPrivateFontCollection")
	gdipPrivateAddMem   = gdiplus.NewProc("GdipPrivateAddMemoryFont")
	gdipCollFamilyCount = gdiplus.NewProc("GdipGetFontCollectionFamilyCount")
	gdipCollFamilyList  = gdiplus.NewProc("GdipGetFontCollectionFamilyList")
	gdipDeleteColl      = gdiplus.NewProc("GdipDeletePrivateFontCollection")
)

// faFontFamily loads the embedded Vazirmatn faces once and returns the
// family. Falls back to Tahoma (ships with Windows and carries Persian
// glyphs), then to the Latin family, so Persian text still renders if the
// private collection route ever fails.
func (g *guiState) faFontFamily() uintptr {
	if g.faFamily != 0 {
		return g.faFamily
	}
	var coll uintptr
	if st, _, _ := gdipNewPrivateColl.Call(uintptr(unsafe.Pointer(&coll))); st == 0 && coll != 0 {
		ok := true
		for _, data := range [][]byte{vazirRegular, vazirBold} {
			if st, _, _ := gdipPrivateAddMem.Call(coll, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data))); st != 0 {
				ok = false
			}
		}
		var count int32
		gdipCollFamilyCount.Call(coll, uintptr(unsafe.Pointer(&count)))
		if ok && count > 0 {
			fams := make([]uintptr, count)
			var found int32
			gdipCollFamilyList.Call(coll, uintptr(count), uintptr(unsafe.Pointer(&fams[0])), uintptr(unsafe.Pointer(&found)))
			if found > 0 && fams[0] != 0 {
				g.fontCollection = coll
				g.faFamily = fams[0]
				return g.faFamily
			}
		}
		gdipDeleteColl.Call(coll)
	}
	var fam uintptr
	gdipCreateFontFam.Call(uintptr(unsafe.Pointer(wstr("Tahoma"))), 0, uintptr(unsafe.Pointer(&fam)))
	if fam != 0 {
		g.faFamily = fam
		g.faFamilyOwned = true
		return fam
	}
	return g.fontFamily
}
