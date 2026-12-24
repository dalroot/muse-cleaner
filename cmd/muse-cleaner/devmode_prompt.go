//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// promptOpenDeveloperSettings asks the user (in the active UI language) whether
// to open Windows Developer Mode settings (ms-settings:developers). Explains
// clearly that their existing Store Muse install was kept untouched and that
// Developer Mode can be turned back OFF right after AutoFix completes.
func promptOpenDeveloperSettings() {
	go func() {
		defer func() { _ = recover() }()
		title := "Enable Developer Mode Once"
		body := "Windows Developer Mode is needed once to register the patched copy of Muse.\n\n" +
			"• Your existing Store Muse install was kept completely safe and untouched.\n" +
			"• After AutoFix finishes, you can turn Developer Mode back OFF and Muse will keep working.\n\n" +
			"Open Developer Mode settings now?"
		if rtl() {
			title = "فعال‌سازی یک‌بارهٔ Developer Mode"
			body = "برای یک‌بار ثبت اولیهٔ کپی پچ‌شدهٔ Muse، روشن‌بودن Developer Mode ویندوز لازم است.\n\n" +
				"• به نسخهٔ فعلی Muse شما هیچ دستی زده نشد و کاملاً سالم است.\n" +
				"• بلافاصله بعد از اتمام AutoFix می‌توانید دوباره آن را خاموش کنید و Muse بدون مشکل کار می‌کند.\n\n" +
				"آیا صفحهٔ تنظیمات Developer Mode همین الان باز شود؟"
		}
		tPtr, _ := syscall.UTF16PtrFromString(title)
		bPtr, _ := syscall.UTF16PtrFromString(body)
		ret, _, _ := mbProcMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), mbYesNo|mbIconInformation|mbDefButton1)
		if ret == idYes {
			openURL("ms-settings:developers")
		}
	}()
}
