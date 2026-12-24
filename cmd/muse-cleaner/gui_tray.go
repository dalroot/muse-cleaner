package main

// System-tray support: while the internal proxy is running, closing the
// window hides it to the tray instead of killing the core and leaving
// Muse without its proxy. Double-click restores; the tray menu offers
// Show / Stop / Exit-and-stop. The Stop button in the window does the
// same clean shutdown without exiting.

import "unsafe"

var (
	procShellNotify = shell32G.NewProc("Shell_NotifyIconW")
	procCreatePopup = user32G.NewProc("CreatePopupMenu")
	procAppendMenu  = user32G.NewProc("AppendMenuW")
	procTrackPopup  = user32G.NewProc("TrackPopupMenu")
	procDestroyMenu = user32G.NewProc("DestroyMenu")
	procGetCursor   = user32G.NewProc("GetCursorPos")
)

const (
	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	swHide          = 0
	swRestore       = 9

	trayCmdRestore = 1001
	trayCmdStop    = 1002
	trayCmdExit    = 1003
)

// notifyIconData mirrors NOTIFYICONDATAW (64-bit layout).
type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutVersion  uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

func copyUTF16(dst []uint16, s string) {
	src := wstr(s)
	for i := range dst {
		if i == len(dst)-1 {
			dst[i] = 0
			return
		}
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(src), uintptr(i)*2))
		dst[i] = c
		if c == 0 {
			return
		}
	}
}

func (g *guiState) trayData() notifyIconData {
	var d notifyIconData
	d.cbSize = uint32(unsafe.Sizeof(d))
	d.hWnd = g.hwnd
	d.uID = 1
	d.uFlags = nifMessage | nifIcon | nifTip
	d.uCallbackMessage = wmAppTray
	d.hIcon = dollIcon()
	copyUTF16(d.szTip[:], "Muse Cleaner")
	return d
}

// hideToTray adds the tray icon (with a one-time balloon) and hides the
// window; the internal core keeps running.
func (g *guiState) hideToTray() {
	d := g.trayData()
	d.uFlags |= nifInfo
	copyUTF16(d.szInfo[:], S().TrayTip)
	copyUTF16(d.szInfoTitle[:], "Muse Cleaner")
	procShellNotify.Call(nimAdd, uintptr(unsafe.Pointer(&d)))
	g.inTray = true
	procShowWin.Call(g.hwnd, swHide)
}

func (g *guiState) removeTrayIcon() {
	if !g.inTray {
		return
	}
	d := g.trayData()
	procShellNotify.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
	g.inTray = false
}

func (g *guiState) restoreFromTray() {
	g.removeTrayIcon()
	procShowWin.Call(g.hwnd, swRestore)
	procSetForeground.Call(g.hwnd)
	g.invalidateAll()
}

func (g *guiState) onTrayEvent(event uint32) {
	switch event {
	case wmLButtonDblClk:
		g.restoreFromTray()
	case wmRButtonUp:
		menu, _, _ := procCreatePopup.Call()
		if menu == 0 {
			return
		}
		procAppendMenu.Call(menu, 0, trayCmdRestore, uintptr(unsafe.Pointer(wstr(S().TrayRestore))))
		procAppendMenu.Call(menu, 0, trayCmdStop, uintptr(unsafe.Pointer(wstr(S().BtnStop))))
		procAppendMenu.Call(menu, 0, trayCmdExit, uintptr(unsafe.Pointer(wstr(S().TrayExit))))
		var pt struct{ X, Y int32 }
		procGetCursor.Call(uintptr(unsafe.Pointer(&pt)))
		procSetForeground.Call(g.hwnd)
		procTrackPopup.Call(menu, 0x0002 /*TPM_RIGHTBUTTON*/, uintptr(pt.X), uintptr(pt.Y), 0, g.hwnd, 0)
		procDestroyMenu.Call(menu)
	}
}

func (g *guiState) onTrayCommand(cmd uint32) {
	switch cmd {
	case trayCmdRestore:
		g.restoreFromTray()
	case trayCmdStop:
		g.jobStop()
		g.restoreFromTray()
	case trayCmdExit:
		g.removeTrayIcon()
		// wmDestroy stops the internal proxy cleanly.
		procDestroyWin.Call(g.hwnd)
	}
}
