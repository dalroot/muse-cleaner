//go:build windows

package main

import (
	"syscall"
	"unsafe"

	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/win32"
)

const (
	mbRight      = 0x00080000
	mbRTLReading = 0x00100000
)

// enableDeveloperModeElevated enables Windows Developer Mode via the official
// registry value using a single standard UAC prompt, then verifies read-back.
func enableDeveloperModeElevated() bool {
	code, err := win32.RunElevated("reg.exe", "add",
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`,
		"/v", "AllowDevelopmentWithoutDevLicense",
		"/t", "REG_DWORD", "/d", "1", "/f")
	return err == nil && code == 0 && proxy.IsDeveloperModeEnabled()
}

// promptOpenDeveloperSettings asks the user (in the active UI language, with
// proper RTL flags in Persian) to enable Developer Mode once via UAC.
// Falls back to opening ms-settings:developers if UAC is cancelled or fails.
func promptOpenDeveloperSettings() {
	go func() {
		defer func() { _ = recover() }()
		flags := uintptr(mbYesNo | mbIconInformation | mbDefButton1)
		title := "Enable Developer Mode"
		body := "Dear user, to use Muse Cleaner you need to enable Developer Mode once.\n\n" +
			"• Your existing Muse install was kept completely safe and untouched.\n" +
			"• Click Yes to enable Developer Mode automatically (requires one Windows admin prompt).\n" +
			"• After AutoFix finishes, you can turn Developer Mode back OFF anytime.\n\n" +
			"Enable Developer Mode now?"
		if rtl() {
			flags |= mbRight | mbRTLReading
			title = "فعال‌سازی حالت توسعه‌دهنده"
			body = "کاربر گرامی، برای استفاده از برنامه باید قابلیت توسعه (Developer Mode) یک بار فعال شود.\n\n" +
				"• به نسخهٔ فعلی Muse شما هیچ دستی زده نشد و کاملاً سالم است.\n" +
				"• با زدن Yes، این گزینه با تأیید ادمین ویندوز (UAC) به‌صورت خودکار فعال می‌شود.\n" +
				"• بعد از اتمام AutoFix می‌توانید دوباره آن را خاموش کنید.\n\n" +
				"آیا حالت توسعه‌دهنده همین الان فعال شود؟"
		}
		tPtr, _ := syscall.UTF16PtrFromString(title)
		bPtr, _ := syscall.UTF16PtrFromString(body)
		ret, _, _ := mbProcMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
		if ret == idYes {
			if enableDeveloperModeElevated() {
				logRunLine("Developer Mode enabled by user consent (verified)")
				return
			}
			openURL("ms-settings:developers")
		}
	}()
}
