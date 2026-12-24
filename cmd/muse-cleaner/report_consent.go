//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/dalroot/muse-cleaner/pkg/doctor"
	"github.com/dalroot/muse-cleaner/pkg/report"
)

var mbProcMessageBoxW = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")

const (
	mbYesNo           = 0x00000004
	mbIconInformation = 0x00000040
	mbDefButton1      = 0x00000000
	idYes             = 6
)

func currentMuseVersion() string {
	if pkg := doctor.InspectPackage(); pkg.Version != "" {
		return pkg.Version
	}
	return "unknown"
}

func friendlyErrorLine(errText string) string {
	s := strings.TrimSpace(errText)
	if i := strings.Index(s, "\n"); i > 0 {
		s = s[:i]
	}
	r := []rune(s)
	if len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return s
}

func friendlyCategoryLabel(cat string, isRTL bool) string {
	if isRTL {
		switch cat {
		case "internal_proxy":
			return "پروکسی داخلی"
		case "network":
			return "اتصال / شبکه"
		case "gates":
			return "بررسی پچ‌ها"
		case "region":
			return "منطقه / کشور"
		case "waitlist":
			return "لیست انتظار"
		case "card":
			return "تأیید سن/کارت"
		case "vm_lease":
			return "سرور مجازی (VM)"
		default:
			return "خطای عمومی"
		}
	}
	switch cat {
	case "internal_proxy":
		return "Internal proxy"
	case "network":
		return "Network / proxy"
	case "gates":
		return "Patch check"
	case "region":
		return "Region / country"
	case "waitlist":
		return "Waitlist"
	case "card":
		return "Age / card check"
	case "vm_lease":
		return "VM lease"
	default:
		return "General error"
	}
}

// promptAndSubmitReport shows a short, warm, high-trust consent dialog
// (no scary raw log wall) and sends the sanitized report only when the user
// clicks Yes. Runs off the UI thread; any network error fails silently.
func promptAndSubmitReport(rep report.ErrorReport) {
	go func() {
		defer func() { _ = recover() }()
		if rep.CleanerVersion == "" {
			rep.CleanerVersion = Version
		}
		if rep.MuseVersion == "" {
			rep.MuseVersion = currentMuseVersion()
		}
		if rep.WindowsVersion == "" {
			rep.WindowsVersion = report.DetectWindowsVersion()
		}
		if rep.LogText == "" {
			rep.LogText = report.ReadLogTail(runLogPath(), report.MaxLogTextRunes)
		}
		_, norm, ok := report.BuildReportPayload(rep)
		if !ok {
			return
		}

		isRTL := rtl()
		catLabel := friendlyCategoryLabel(norm.ReasonCategory, isRTL)
		shortErr := friendlyErrorLine(norm.ErrorText)

		title := "Help Improve Muse Cleaner"
		body := fmt.Sprintf(
			"Something didn't work as expected.\n"+
				"Sending an anonymous report helps us fix this faster for everyone.\n\n"+
				"What's included:\n"+
				"• Muse Cleaner %s  |  Muse %s\n"+
				"• %s\n"+
				"• Issue: %s (%s)\n"+
				"• Summary: %s\n"+
				"• Sanitized diagnostic log\n\n"+
				"No username, email, password, or full IP address is ever sent.\n\n"+
				"Send this anonymous report now?",
			norm.CleanerVersion, norm.MuseVersion,
			norm.WindowsVersion,
			catLabel, norm.Stage,
			shortErr,
		)

		if isRTL {
			title = "کمک به بهبود Muse Cleaner"
			body = fmt.Sprintf(
				"یک خطای فنی رخ داد.\n"+
					"ارسال این گزارش ناشناس کمک می‌کند این مشکل سریع‌تر برای همه برطرف شود.\n\n"+
					"اطلاعاتی که ارسال می‌شود:\n"+
					"• Muse Cleaner %s  |  Muse %s\n"+
					"• %s\n"+
					"• موضوع: %s (%s)\n"+
					"• خلاصه: %s\n"+
					"• لاگ فنی پاک‌سازی‌شده\n\n"+
					"هیچ نام کاربری، ایمیل، رمز یا آی‌پی کامل ارسال نمی‌شود.\n\n"+
					"آیا این گزارش ناشناس ارسال شود؟",
				norm.CleanerVersion, norm.MuseVersion,
				norm.WindowsVersion,
				catLabel, norm.Stage,
				shortErr,
			)
		}

		tPtr, _ := syscall.UTF16PtrFromString(title)
		bPtr, _ := syscall.UTF16PtrFromString(body)
		ret, _, _ := mbProcMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), mbYesNo|mbIconInformation|mbDefButton1)
		if ret == idYes {
			report.SubmitAsync(norm)
		}
	}()
}
