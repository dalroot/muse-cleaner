package main

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/dalroot/muse-cleaner/pkg/cleaner"
	"github.com/dalroot/muse-cleaner/pkg/doctor"
	"github.com/dalroot/muse-cleaner/pkg/envsync"
	"github.com/dalroot/muse-cleaner/pkg/patcher"
	"github.com/dalroot/muse-cleaner/pkg/proxy"
	"github.com/dalroot/muse-cleaner/pkg/report"
	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// Native Win32 GUI v0.5.1: fixed-size compact window, GDI+ rendering,
// animated Muse doll, async status, double-buffered paint. The UI thread
// is pinned (LockOSThread) and owns an STA; all work runs on goroutines
// that post refresh messages. Zero dependencies.

var (
	user32G   = syscall.NewLazyDLL("user32.dll")
	kernel32G = syscall.NewLazyDLL("kernel32.dll")
	shell32G  = syscall.NewLazyDLL("shell32.dll")
	gdi32     = syscall.NewLazyDLL("gdi32.dll")
	gdiplus   = syscall.NewLazyDLL("gdiplus.dll")

	procRegClass      = user32G.NewProc("RegisterClassExW")
	procCreateWin     = user32G.NewProc("CreateWindowExW")
	procDefWinProc    = user32G.NewProc("DefWindowProcW")
	procGetMessage    = user32G.NewProc("GetMessageW")
	procTranslate     = user32G.NewProc("TranslateMessage")
	procDispatch      = user32G.NewProc("DispatchMessageW")
	procPostQuit      = user32G.NewProc("PostQuitMessage")
	procDestroyWin    = user32G.NewProc("DestroyWindow")
	procKillTimer     = user32G.NewProc("KillTimer")
	procSetForeground = user32G.NewProc("SetForegroundWindow")
	procBringToTop    = user32G.NewProc("BringWindowToTop")
	procFindWindow    = user32G.NewProc("FindWindowW")
	procCreateMutex   = kernel32G.NewProc("CreateMutexW")
	procGetLastErr    = kernel32G.NewProc("GetLastError")
	procPostMsg       = user32G.NewProc("PostMessageW")
	procSendMsg       = user32G.NewProc("SendMessageW")
	procShowWin       = user32G.NewProc("ShowWindow")
	procUpdateWin     = user32G.NewProc("UpdateWindow")
	procBeginPaint    = user32G.NewProc("BeginPaint")
	procEndPaint      = user32G.NewProc("EndPaint")
	procGetClientRect = user32G.NewProc("GetClientRect")
	procInvalidate    = user32G.NewProc("InvalidateRect")
	procSetTimer      = user32G.NewProc("SetTimer")
	procLoadCursor    = user32G.NewProc("LoadCursorW")
	procSetCursor     = user32G.NewProc("SetCursor")
	procShellExecute  = shell32G.NewProc("ShellExecuteW")
	procTrackMouse    = user32G.NewProc("TrackMouseEvent")
	procSetCapture    = user32G.NewProc("SetCapture")
	procReleaseCap    = user32G.NewProc("ReleaseCapture")
	procAdjustRect    = user32G.NewProc("AdjustWindowRectEx")
	procGetDpiForWin  = user32G.NewProc("GetDpiForWindow")
	procSetDpiCtx     = user32G.NewProc("SetProcessDpiAwarenessContext")
	procSetWindowPos  = user32G.NewProc("SetWindowPos")
	procGetSysMetrics = user32G.NewProc("GetSystemMetrics")
	procGetDC         = user32G.NewProc("GetDC")
	procReleaseDC     = user32G.NewProc("ReleaseDC")
	procFreeConsole   = kernel32G.NewProc("FreeConsole")
	procGetModule     = kernel32G.NewProc("GetModuleHandleW")
	procMessageBox    = user32G.NewProc("MessageBoxW")

	procCreateCompatDC  = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatBmp = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObj       = gdi32.NewProc("SelectObject")
	procDeleteObject    = gdi32.NewProc("DeleteObject")
	procDeleteDC        = gdi32.NewProc("DeleteDC")
	procBitBlt          = gdi32.NewProc("BitBlt")
)

// --- GDI+ flat API ---

type gdipRect struct{ X, Y, W, H int32 }
type gdipRectF struct{ X, Y, W, H float32 }

type gdipBitmapData struct {
	Width       uint32
	Height      uint32
	Stride      int32
	PixelFormat int32
	Scan0       unsafe.Pointer
	Reserved    uintptr
}

const (
	pixelFormat32bppPARGB = 0xE200B
	imageLockModeWrite    = 2
	smoothingAntiAlias    = 4
	interpBilinear        = 3
	interpHighQuality     = 7
	textHintAntiAlias     = 4
	fontStyleRegular      = 0
	fontStyleBold         = 1
	unitPixel             = 2
	sfAlignNear           = 0
	sfAlignCenter         = 1
	sfAlignFar            = 2
	sfNoWrap              = 0x1000
	sfNoClip              = 0x4000
	sfDirectionRTL        = 0x0001
	gradModeHorizontal    = 0
	gradModeVertical      = 1
	gradModeForwardDiag   = 2
)

var (
	gdipStartup         = gdiplus.NewProc("GdiplusStartup")
	gdipShutdown        = gdiplus.NewProc("GdiplusShutdown")
	gdipCreateFromHDC   = gdiplus.NewProc("GdipCreateFromHDC")
	gdipDeleteGraphics  = gdiplus.NewProc("GdipDeleteGraphics")
	gdipSetSmoothing    = gdiplus.NewProc("GdipSetSmoothingMode")
	gdipSetInterp       = gdiplus.NewProc("GdipSetInterpolationMode")
	gdipSetTextHint     = gdiplus.NewProc("GdipSetTextRenderingHint")
	gdipCreateSolidFill = gdiplus.NewProc("GdipCreateSolidFill")
	gdipCreateLineBrush = gdiplus.NewProc("GdipCreateLineBrushFromRect")
	gdipCreatePen1      = gdiplus.NewProc("GdipCreatePen1")
	gdipDeleteBrush     = gdiplus.NewProc("GdipDeleteBrush")
	gdipDeletePen       = gdiplus.NewProc("GdipDeletePen")
	gdipCreatePath      = gdiplus.NewProc("GdipCreatePath")
	gdipDeletePath      = gdiplus.NewProc("GdipDeletePath")
	gdipAddPathArc      = gdiplus.NewProc("GdipAddPathArc")
	gdipAddPathLine     = gdiplus.NewProc("GdipAddPathLine")
	gdipAddPathEllipse  = gdiplus.NewProc("GdipAddPathEllipse")
	gdipClosePathFigure = gdiplus.NewProc("GdipClosePathFigure")
	gdipFillPath        = gdiplus.NewProc("GdipFillPath")
	gdipDrawPath        = gdiplus.NewProc("GdipDrawPath")
	gdipFillEllipse     = gdiplus.NewProc("GdipFillEllipse")
	gdipDrawEllipse     = gdiplus.NewProc("GdipDrawEllipse")
	gdipFillRect        = gdiplus.NewProc("GdipFillRectangle")
	gdipDrawLine        = gdiplus.NewProc("GdipDrawLine")
	gdipSetClipPath     = gdiplus.NewProc("GdipSetClipPath")
	gdipSetClipRect     = gdiplus.NewProc("GdipSetClipRect")
	gdipTranslate       = gdiplus.NewProc("GdipTranslateWorldTransform")
	gdipResetClip       = gdiplus.NewProc("GdipResetClip")
	gdipCreateFontFam   = gdiplus.NewProc("GdipCreateFontFamilyFromName")
	gdipDeleteFontFam   = gdiplus.NewProc("GdipDeleteFontFamily")
	gdipCreateFont      = gdiplus.NewProc("GdipCreateFont")
	gdipDeleteFont      = gdiplus.NewProc("GdipDeleteFont")
	gdipCreateStringFmt = gdiplus.NewProc("GdipCreateStringFormat")
	gdipDeleteStringFmt = gdiplus.NewProc("GdipDeleteStringFormat")
	gdipSetFmtAlign     = gdiplus.NewProc("GdipSetStringFormatAlign")
	gdipSetFmtLineAlign = gdiplus.NewProc("GdipSetStringFormatLineAlign")
	gdipDrawString      = gdiplus.NewProc("GdipDrawString")
	gdipMeasureString   = gdiplus.NewProc("GdipMeasureString")
	gdipCreateBitmap    = gdiplus.NewProc("GdipCreateBitmapFromScan0")
	gdipLockBits        = gdiplus.NewProc("GdipBitmapLockBits")
	gdipUnlockBits      = gdiplus.NewProc("GdipBitmapUnlockBits")
	gdipDisposeImage    = gdiplus.NewProc("GdipDisposeImage")
	gdipDrawImageRect   = gdiplus.NewProc("GdipDrawImageRect")
)

func f32(f float32) uintptr { return uintptr(math.Float32bits(f)) }

func gdipCreateBitmapFromScan0(w, h, stride int32, format int32, scan0 unsafe.Pointer, bmp *uintptr) int32 {
	r, _, _ := gdipCreateBitmap.Call(uintptr(w), uintptr(h), uintptr(stride), uintptr(format), uintptr(scan0), uintptr(unsafe.Pointer(bmp)))
	return int32(r)
}

func gdipBitmapLockBits(bmp uintptr, rect *gdipRect, flags uint32, format int32, data *gdipBitmapData) int32 {
	r, _, _ := gdipLockBits.Call(bmp, uintptr(unsafe.Pointer(rect)), uintptr(flags), uintptr(format), uintptr(unsafe.Pointer(data)))
	return int32(r)
}

func gdipBitmapUnlockBits(bmp uintptr, data *gdipBitmapData) int32 {
	r, _, _ := gdipUnlockBits.Call(bmp, uintptr(unsafe.Pointer(data)))
	return int32(r)
}

func disposeImage(img uintptr) { gdipDisposeImage.Call(img) }

// argb builds a GDI+ ARGB color.
func argb(a, r, g, b byte) uint32 {
	return uint32(a)<<24 | uint32(r)<<16 | uint32(g)<<8 | uint32(b)
}

var (
	cBg           = argb(255, 255, 250, 245)
	cCard         = argb(255, 255, 255, 255)
	cShadow       = argb(20, 120, 60, 40)
	cInk          = argb(255, 58, 46, 42)
	cMuted        = argb(255, 151, 129, 111)
	cFaint        = argb(255, 194, 166, 147)
	cCoral1       = argb(255, 255, 125, 109)
	cCoral2       = argb(255, 255, 90, 77)
	cCoralText    = argb(255, 232, 90, 79)
	cChipBg       = argb(255, 255, 241, 230)
	cChipText     = argb(255, 194, 106, 82)
	cVerBg        = argb(255, 255, 233, 228)
	cPeach1       = argb(255, 255, 248, 239)
	cPeach2       = argb(255, 255, 228, 207)
	cPeachRing    = argb(255, 246, 221, 200)
	cBtnBorder    = argb(255, 255, 220, 212)
	cBtnHover     = argb(255, 255, 244, 240)
	cBtnHoverBdr  = argb(255, 255, 185, 171)
	cGreen        = argb(255, 47, 168, 79)
	cGreenBg      = argb(255, 227, 245, 233)
	cRed          = argb(255, 214, 69, 69)
	cRedBg        = argb(255, 251, 228, 228)
	cAmber        = argb(255, 232, 161, 58)
	cAmberBg      = argb(255, 253, 240, 218)
	cActive       = argb(255, 255, 111, 97)
	cPendingBg    = argb(255, 246, 233, 220)
	cVerdictGood  = argb(255, 226, 245, 232)
	cVerdictGoodT = argb(255, 30, 122, 60)
	cVerdictBad   = argb(255, 251, 228, 228)
	cVerdictBadT  = argb(255, 179, 55, 55)
	cWhite        = argb(255, 255, 255, 255)
	cBarWhite     = argb(217, 255, 255, 255)
	cDisabledBg   = argb(255, 240, 231, 222)
	cDisabledTx   = argb(255, 180, 163, 150)
)

// --- window constants ---

const (
	wmDestroy       = 0x0002
	wmSize          = 0x0005
	wmPaint         = 0x000F
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmEraseBkgnd    = 0x0014
	wmGetMinMaxInfo = 0x0024
	wmMouseMove     = 0x0200
	wmMouseWheel    = 0x020A
	wmCommand       = 0x0111
	wmLButtonDown   = 0x0201
	wmLButtonUp     = 0x0202
	wmMouseLeave    = 0x02A3
	wmSetCursor     = 0x0020
	wmKeyDown       = 0x0100
	wmTimer         = 0x0113
	wmDpiChanged    = 0x02E0
	wmSetIcon       = 0x0080
	wmApp           = 0x8000
	wmAppRefresh    = wmApp + 1
	wmAppDollReady  = wmApp + 2
	wmAppTray       = wmApp + 3

	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsThickFrame  = 0x00040000
	wsMinimizeBox = 0x00020000
	wsMaximizeBox = 0x00010000
	wsClipChild   = 0x02000000

	// Standard resizable overlapped window frame.
	guiStyle        = wsCaption | wsSysMenu | wsThickFrame | wsMinimizeBox | wsMaximizeBox | wsClipChild
	swShow          = 5
	swpNoZOrder     = 0x0004
	swpNoActivate   = 0x0010
	iconBig         = 1
	iconSmall       = 0
	tmeLeave        = 0x00000002
	keyTab          = 0x09
	keyReturn       = 0x0D
	keySpace        = 0x20
	keyShift        = 0x10
	smCxScreen      = 0
	smCyScreen      = 1
	srccopy         = 0x00CC0020
	dpiPerMonitorV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)

	// Balanced default size: neither large nor small. Fullscreen keeps a
	// centered content column (maxContentW) instead of stretching.
	clientW     = 500
	clientH     = 700
	minClientW  = 440
	minClientH  = 600
	maxContentW = 760
	dollTimerID = 1
)

func wstr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

// msgStruct mirrors the Win32 MSG struct (48 bytes on 64-bit, including
// lPrivate). A short struct lets GetMessageW write past its end and corrupt
// the message-loop stack frame.
type msgStruct struct {
	hwnd     uintptr
	message  uint32
	_        uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	ptX      int32
	ptY      int32
	lPrivate uint32
	_        uint32
}

// paintStruct mirrors PAINTSTRUCT (72 bytes on 64-bit; rcPaint starts at
// offset 16).
type paintStruct struct {
	hdc         uintptr
	fErase      int32
	_           int32
	rcPaint     [4]int32
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type winRect struct{ L, T, R, B int32 }

type trackMouseEvent struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   uintptr
	dwHoverTime uint32
}

// --- GUI state ---

type stepState int

const (
	stepPending stepState = iota
	stepRun
	stepOK
	stepFail
)

type stepRow struct {
	label  string
	state  stepState
	detail string
}

type statusData struct {
	proxyText string
	proxyOK   bool
	fwText    string
	fwOK      bool
	exitText  string
	exitOK    bool
	ready     bool
}

type guiState struct {
	hwnd uintptr

	mu       sync.Mutex
	status   statusData
	steps    []stepRow
	verdict  string
	verdictK int // 0 neutral, 1 good, 2 bad
	progress float32
	running  bool
	doll     dollState
	dollTick int // milestone countdown in timer ticks

	// UI-thread only below.
	scale       float32
	hover       int
	pressed     int
	linkHover   int
	pressedLink int
	focus       int
	tracking    bool
	frame       int
	dollReady   bool
	gdipToken   uintptr
	memDC       uintptr
	memBmp      uintptr
	memW, memH  int32
	fonts       map[string]uintptr
	fontFamily  uintptr
	faFamily    uintptr
	// faFamilyOwned is true when faFamily came from
	// GdipCreateFontFamilyFromName (Tahoma fallback) and must be deleted
	// directly; a private-collection family dies with its collection.
	faFamilyOwned  bool
	fontCollection uintptr
	langHover      bool
	langPressed    bool
	// Progress-card scroll (UI thread only; pendingScrollStep is set by
	// job goroutines under mu and applied on the next paint).
	scrollY           float32
	pendingScrollStep int
	scrollDrag        bool
	scrollHover       bool
	dragStartY        float32
	dragStartS        float32
	// Tray state.
	inTray bool
	// Collapsible secondary tools section (collapsed by default for clean UI).
	toolsExpanded bool
	toolsHover    bool
	// Inline ping pill state (mu-protected, shown right inside the Ping pill).
	pingBusy bool
	pingText string
	pingKind int // 0 neutral, 1 ok, 2 fail
	// GDI+ object caches (UI thread only) to avoid per-frame alloc/free churn.
	brushCache   map[uint32]uintptr
	fmtCache     map[uint32]uintptr
	measureCache map[string]float32
}

var gui guiState

func (g *guiState) postRefresh() {
	procPostMsg.Call(g.hwnd, wmAppRefresh, 0, 0)
}

func (g *guiState) snapshot() (statusData, []stepRow, string, int, float32, bool, dollState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	steps := make([]stepRow, len(g.steps))
	copy(steps, g.steps)
	return g.status, steps, g.verdict, g.verdictK, g.progress, g.running, g.doll
}

func (g *guiState) setSteps(rows []stepRow) {
	g.mu.Lock()
	g.steps = rows
	g.mu.Unlock()
	g.postRefresh()
}

func (g *guiState) setStep(i int, state stepState, detail string) {
	g.mu.Lock()
	if i >= 0 && i < len(g.steps) {
		g.steps[i].state = state
		if detail != "" {
			g.steps[i].detail = detail
		}
	}
	if state == stepRun || state == stepFail {
		g.pendingScrollStep = i
	}
	g.mu.Unlock()
	g.postRefresh()
}

func (g *guiState) setVerdict(text string, kind int) {
	g.mu.Lock()
	g.verdict = text
	g.verdictK = kind
	g.mu.Unlock()
	g.postRefresh()
}

func (g *guiState) setProgress(f float32) {
	g.mu.Lock()
	g.progress = f
	g.mu.Unlock()
	g.postRefresh()
}

// finishJob ends a job: doll celebrates on success, status refreshes.
func (g *guiState) finishJob(success bool) {
	g.mu.Lock()
	g.pendingScrollStep = -2 // reveal the verdict banner
	g.running = false
	g.progress = 0
	if success {
		g.doll = dollMilestone
		g.dollTick = 84 // ~7s at 83ms
	} else {
		g.doll = dollIdle
		g.dollTick = 0
	}
	g.mu.Unlock()
	g.postRefresh()
	refreshStatusAsync()
}

// refreshStatusAsync loads status off the UI thread (COM + proxy scan +
// exit geo) and posts the result. The window paints immediately with the
// placeholder status.
func refreshStatusAsync() {
	go func() {
		runtime.LockOSThread()
		done := win32.InitCOMApartment()
		defer done()
		sd := statusData{proxyText: S().ProxyNotFound, fwText: S().FwOff, exitText: S().ExitPending, ready: true}
		proxyURL := ""
		if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
			proxyURL = detected[0].URL()
			sd.proxyText = strings.TrimPrefix(strings.TrimPrefix(proxyURL, "socks5://"), "http://")
			sd.proxyOK = true
		}
		if proxy.ForceProxyActive() {
			sd.fwText = S().FwOn
			sd.fwOK = true
		}
		if proxyURL != "" {
			if geo, err := envsync.DetectExitGeo(proxyURL); err == nil {
				sd.exitText = fmt.Sprintf("%s · %s", geo.CountryCode, geo.IP)
				sd.exitOK = envsync.IsLaunchedMarket(geo.CountryCode)
			}
		}
		gui.mu.Lock()
		gui.status = sd
		gui.mu.Unlock()
		gui.postRefresh()
	}()
}

func runGUI(autoFixOnStart, waitMutex bool) int {
	runtime.LockOSThread()
	// Single instance: a second launch foregrounds the existing window
	// instead of stacking up windowless processes.
	// After an in-app update the new instance starts while the old one
	// is still exiting; waitMutex retries instead of foregrounding the
	// dying window and quitting (P0-6).
	for attempt := 0; ; attempt++ {
		procCreateMutex.Call(0, 0, uintptr(unsafe.Pointer(wstr(`Local\MuseCleanerGUI`))))
		e, _, _ := procGetLastErr.Call()
		if e != 183 { // not ERROR_ALREADY_EXISTS: we own the mutex
			break
		}
		if waitMutex && attempt < 40 {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if h, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(wstr("MuseCleanerGUI"))), 0); h != 0 {
			procShowWin.Call(h, 9) // SW_RESTORE
			procSetForeground.Call(h)
		}
		return 0
	}
	reconcileStaleInternalState()
	procFreeConsole.Call()
	procSetDpiCtx.Call(dpiPerMonitorV2)
	doneCOM := win32.InitCOMApartment()
	defer doneCOM()

	var startup struct {
		Version                  uint32
		DebugEventCallback       uintptr
		SuppressBackgroundThread int32
		SuppressExternalCodecs   int32
	}
	startup.Version = 1
	if st, _, _ := gdipStartup.Call(uintptr(unsafe.Pointer(&gui.gdipToken)), uintptr(unsafe.Pointer(&startup)), 0); st != 0 {
		return 1
	}
	defer gdipShutdown.Call(gui.gdipToken)

	hInst, _, _ := procGetModule.Call(0)
	cursor, _, _ := procLoadCursor.Call(0, 32512) // IDC_ARROW
	icon := dollIcon()
	className := wstr("MuseCleanerGUI")
	wc := wndClassEx{
		style:         0x0003, // CS_HREDRAW|CS_VREDRAW
		lpfnWndProc:   syscall.NewCallback(guiWndProc),
		hInstance:     hInst,
		hIcon:         icon,
		hCursor:       cursor,
		hbrBackground: 0,
		lpszClassName: className,
		hIconSm:       icon,
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	if r, _, _ := procRegClass.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 1
	}

	style := uintptr(guiStyle)
	// Initial scale from system DPI (96 default); refined after creation.
	gui.scale = 1
	rect := winRect{0, 0, clientW, clientH}
	procAdjustRect.Call(uintptr(unsafe.Pointer(&rect)), style, 0, 0)
	winW := rect.R - rect.L
	winH := rect.B - rect.T
	screenW, _, _ := procGetSysMetrics.Call(smCxScreen)
	screenH, _, _ := procGetSysMetrics.Call(smCyScreen)
	x := (int32(screenW) - winW) / 2
	y := (int32(screenH) - winH) / 2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	hwnd, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(wstr("Muse Cleaner v"+Version))),
		style, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), 0, 0, hInst, 0)
	if hwnd == 0 {
		return 1
	}
	gui.hwnd = hwnd
	gui.hover, gui.pressed, gui.focus = -1, -1, 0
	gui.pendingScrollStep = -1
	gui.linkHover, gui.pressedLink = -1, -1
	initLang()
	gui.status = statusData{proxyText: S().StatusChecking, fwText: S().StatusChecking, exitText: S().StatusChecking}
	gui.verdict = S().VerdictReady
	gui.steps = defaultSteps()
	gui.applyDPI(false)
	if icon != 0 {
		procSendMsg.Call(hwnd, wmSetIcon, iconBig, icon)
		procSendMsg.Call(hwnd, wmSetIcon, iconSmall, icon)
	}
	procShowWin.Call(hwnd, swShow)
	procUpdateWin.Call(hwnd)
	procBringToTop.Call(hwnd)
	procSetForeground.Call(hwnd)
	procSetTimer.Call(hwnd, dollTimerID, 250, 0)

	// Async: status + doll decode. The window is already painted.
	refreshStatusAsync()
	if autoFixOnStart {
		// Same path as clicking the AutoFix button (buttons[0]).
		go func() {
			time.Sleep(800 * time.Millisecond)
			gui.activate(0)
		}()
	}
	go func() {
		if err := decodeDollFrames(); err == nil {
			procPostMsg.Call(hwnd, wmAppDollReady, 0, 0)
		}
	}()

	var m msgStruct
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslate.Call(uintptr(unsafe.Pointer(&m)))
		procDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
	gui.dispose()
	return 0
}

func defaultSteps() []stepRow {
	rows := make([]stepRow, len(autoFixSteps))
	for i, l := range autoFixSteps {
		rows[i] = stepRow{label: shortStepLabel(l)}
	}
	return rows
}

// applyDPI reads the window DPI, sets scale and rebuilds cached fonts. With
// keepSize=false it also sizes the window to the default logical client
// size; on a DPI change the suggested rect governs the size. UI thread only.
func (g *guiState) applyDPI(keepSize bool) {
	dpi, _, _ := procGetDpiForWin.Call(g.hwnd)
	if dpi == 0 {
		dpi = 96
	}
	g.scale = float32(dpi) / 96
	if !keepSize {
		// Logical size scaled once by DPI, capped to 92% of the screen so
		// the window never opens oversized on scaled/small displays, then
		// centered. (Screenshot bug: 560x780 logical felt huge at 125%+.)
		cw := float32(clientW) * g.scale
		ch := float32(clientH) * g.scale
		screenW, _, _ := procGetSysMetrics.Call(smCxScreen)
		screenH, _, _ := procGetSysMetrics.Call(smCyScreen)
		if maxW := float32(screenW) * 0.92; cw > maxW {
			cw = maxW
		}
		if maxH := float32(screenH) * 0.92; ch > maxH {
			ch = maxH
		}
		rect := winRect{0, 0, int32(cw), int32(ch)}
		procAdjustRect.Call(uintptr(unsafe.Pointer(&rect)), uintptr(guiStyle), 0, 0)
		winW, winH := rect.R-rect.L, rect.B-rect.T
		x := (int32(screenW) - winW) / 2
		y := (int32(screenH) - winH) / 2
		if x < 0 {
			x = 0
		}
		if y < 0 {
			y = 0
		}
		procSetWindowPos.Call(g.hwnd, 0, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), swpNoZOrder|swpNoActivate)
	}
	g.buildFonts()
	g.invalidateAll()
}

// minTrackSize returns the minimum window size for the min client area.
func (g *guiState) minTrackSize() (int32, int32) {
	rect := winRect{0, 0, int32(float32(minClientW) * g.scale), int32(float32(minClientH) * g.scale)}
	procAdjustRect.Call(uintptr(unsafe.Pointer(&rect)), uintptr(guiStyle), 0, 0)
	return rect.R - rect.L, rect.B - rect.T
}

func (g *guiState) sc(v float32) float32 { return v * g.scale }

func (g *guiState) invalidateAll() {
	procInvalidate.Call(g.hwnd, 0, 0)
}

func (g *guiState) buildFonts() {
	for _, f := range g.fonts {
		gdipDeleteFont.Call(f)
	}
	g.fonts = map[string]uintptr{}
	if g.fontFamily == 0 {
		var fam uintptr
		gdipCreateFontFam.Call(uintptr(unsafe.Pointer(wstr("Segoe UI"))), 0, uintptr(unsafe.Pointer(&fam)))
		g.fontFamily = fam
	}
	family := g.fontFamily
	if rtl() {
		family = g.faFontFamily()
	}
	mk := func(name string, size float32, bold bool) {
		style := uintptr(fontStyleRegular)
		if bold {
			style = fontStyleBold
		}
		var font uintptr
		gdipCreateFont.Call(family, f32(g.sc(size)), style, unitPixel, uintptr(unsafe.Pointer(&font)))
		g.fonts[name] = font
	}
	mk("title", 22, true)
	mk("subtitle", 12.5, false)
	mk("chip", 11.5, true)
	mk("status", 12, false)
	mk("statusBold", 12, true)
	mk("primary", 15.5, true)
	mk("button", 13, true)
	mk("cardTitle", 11, true)
	mk("step", 13, false)
	mk("detail", 11.5, false)
	mk("verdict", 13.5, true)
	mk("footer", 11, false)
}

func (g *guiState) dispose() {
	for _, f := range g.fonts {
		gdipDeleteFont.Call(f)
	}
	if g.fontFamily != 0 {
		gdipDeleteFontFam.Call(g.fontFamily)
	}
	if g.faFamilyOwned && g.faFamily != 0 {
		gdipDeleteFontFam.Call(g.faFamily)
	}
	if g.fontCollection != 0 {
		gdipDeleteColl.Call(g.fontCollection)
	}
	for _, bmps := range dollBitmaps {
		for _, b := range bmps {
			disposeImage(b)
		}
	}
	if g.memBmp != 0 {
		procDeleteObject.Call(g.memBmp)
	}
	if g.memDC != 0 {
		procDeleteDC.Call(g.memDC)
	}
}

func guiWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		gui.paint(hdc, ps.rcPaint)
		procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	case wmEraseBkgnd:
		return 1
	case wmTimer:
		gui.onTimer()
		return 0
	case wmAppRefresh:
		gui.invalidateAll()
		return 0
	case wmAppDollReady:
		buildDollBitmaps()
		gui.dollReady = true
		gui.invalidateAll()
		return 0
	case wmDpiChanged:
		suggested := (*winRect)(unsafe.Add(unsafe.Pointer(nil), lParam))
		procSetWindowPos.Call(hwnd, 0, uintptr(suggested.L), uintptr(suggested.T),
			uintptr(suggested.R-suggested.L), uintptr(suggested.B-suggested.T), swpNoZOrder|swpNoActivate)
		gui.applyDPI(true)
		return 0
	case wmSize:
		gui.invalidateAll()
		return 0
	case wmGetMinMaxInfo:
		// MINMAXINFO: ptMinTrackSize at byte offset 24 (x), 28 (y).
		mw, mh := gui.minTrackSize()
		base := unsafe.Add(unsafe.Pointer(nil), lParam)
		*(*int32)(unsafe.Add(base, 24)) = mw
		*(*int32)(unsafe.Add(base, 28)) = mh
		return 0
	case wmMouseMove:
		gui.onMouseMove(int32(int16(lParam)), int32(int16(lParam>>16)))
		return 0
	case wmMouseWheel:
		// wParam high word is the signed wheel delta (120 per notch).
		delta := float32(int16(wParam >> 16))
		lay := gui.layout()
		// Only scroll when the pointer is over the progress card.
		var pt struct{ X, Y int32 }
		user32G.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
		user32G.NewProc("ScreenToClient").Call(hwnd, uintptr(unsafe.Pointer(&pt)))
		fx := float32(pt.X) - lay.offX
		if fx >= gui.sc(18) && fx < lay.w-gui.sc(18) && float32(pt.Y) >= lay.cardY && float32(pt.Y) < lay.cardY+lay.cardH {
			gui.scrollY -= delta / 120 * gui.sc(48)
			gui.clampScroll()
			gui.invalidateAll()
		}
		return 0
	case wmAppTray:
		gui.onTrayEvent(uint32(lParam & 0xFFFF))
		return 0
	case wmCommand:
		gui.onTrayCommand(uint32(wParam & 0xFFFF))
		return 0
	case wmMouseLeave:
		gui.hover = -1
		gui.scrollHover = false
		gui.linkHover = -1
		gui.langHover = false
		gui.tracking = false
		gui.invalidateAll()
		return 0
	case wmSetCursor:
		if gui.linkHover >= 0 || gui.langHover {
			procSetCursor.Call(handCursor())
			return 1
		}
		r, _, _ := procDefWinProc.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	case wmLButtonDown:
		gui.onLButtonDown(int32(int16(lParam)), int32(int16(lParam>>16)))
		return 0
	case wmLButtonUp:
		gui.onLButtonUp(int32(int16(lParam)), int32(int16(lParam>>16)))
		return 0
	case wmKeyDown:
		gui.onKeyDown(uint32(wParam))
		return 0
	case wmClose:
		gui.mu.Lock()
		running := gui.running
		gui.mu.Unlock()
		if running {
			// Closing mid-AutoFix would kill the job and can leave Muse
			// closed or half-fenced; refuse until the job finishes.
			gui.setVerdict(S().VerdictCloseBlocked, 0)
			return 0
		}
		if internalProxyRunning() && !gui.inTray {
			// The internal core dies with the app; closing would leave
			// Muse without its proxy. Minimize to tray instead. A real
			// exit (with clean stop) lives in the tray menu / Stop button.
			gui.hideToTray()
			return 0
		}
		procDestroyWin.Call(hwnd)
		return 0
	case wmQueryEndSession:
		// Allow Windows shutdown/restart/logoff and prepare to clean up in wmEndSession.
		return 1
	case wmEndSession:
		// Session is actually ending (shutdown/reboot/logoff): undo system proxy,
		// user env, WebView2 policy, firewall fence, and env sync synchronously so
		// the user never reboots into a dead proxy / broken internet.
		if wParam != 0 {
			logRunLine("WM_ENDSESSION: cleaning up before Windows shutdown/logoff")
			gui.removeTrayIcon()
			stopInternalProxy()
			restoreEnvIfApplied()
		}
		return 0
	case wmDestroy:
		gui.removeTrayIcon()
		stopInternalProxy()
		restoreEnvIfApplied()
		procKillTimer.Call(hwnd, dollTimerID)
		procPostQuit.Call(0)
		return 0
	}
	r, _, _ := procDefWinProc.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (g *guiState) onTimer() {
	g.mu.Lock()
	if g.doll == dollMilestone {
		g.dollTick--
		if g.dollTick <= 0 {
			g.doll = dollIdle
		}
	}
	idle := !g.running && g.doll == dollIdle
	g.mu.Unlock()
	g.frame++
	// When idle, redraw the doll only once every 4 ticks (~1 FPS) so idle
	// CPU stays near 0%; while working, animate smoothly at 4 FPS.
	if idle && g.frame%4 != 0 {
		return
	}
	lay := g.layout()
	r := winRect{int32(lay.offX+lay.dollX) - 2, int32(lay.dollY) - 2, int32(lay.offX+lay.dollX+lay.dollSize) + 2, int32(lay.dollY+lay.dollSize) + 2}
	procInvalidate.Call(g.hwnd, uintptr(unsafe.Pointer(&r)), 0)
}

func (g *guiState) onMouseMove(x, y int32) {
	if g.scrollDrag {
		lay := g.layout()
		if lay.maxScroll > 0 && lay.cardViewH > lay.thumbH {
			dy := float32(y) - g.dragStartY
			g.scrollY = g.dragStartS + dy*lay.maxScroll/(lay.cardViewH-lay.thumbH)
			g.clampScroll()
			g.invalidateAll()
		}
		return
	}
	if !g.tracking {
		tme := trackMouseEvent{cbSize: uint32(unsafe.Sizeof(trackMouseEvent{})), dwFlags: tmeLeave, hwndTrack: g.hwnd}
		procTrackMouse.Call(uintptr(unsafe.Pointer(&tme)))
		g.tracking = true
	}
	{
		lay := g.layout()
		fx := float32(x) - lay.offX
		bar := gdipRectF{lay.scrollBarX - g.sc(6), lay.cardViewY, g.sc(18), lay.cardViewH}
		if hov := lay.maxScroll > 0 && pointIn(fx, float32(y), bar); hov != g.scrollHover {
			g.scrollHover = hov
			g.invalidateAll()
		}
	}
	idx := g.buttonAt(x, y)
	if idx != g.hover {
		g.hover = idx
		g.invalidateAll()
	}
	li := g.linkAt(x, y)
	if li != g.linkHover {
		g.linkHover = li
		g.invalidateAll()
	}
	if lh := g.langAt(x, y); lh != g.langHover {
		g.langHover = lh
		g.invalidateAll()
	}
	if th := g.toolsToggleAt(x, y); th != g.toolsHover {
		g.toolsHover = th
		g.invalidateAll()
	}
	if li >= 0 || g.langHover || g.toolsHover || g.switchAt(x, y) || g.updateAt(x, y) || g.pingAt(x, y) || g.stopAt(x, y) {
		procSetCursor.Call(handCursor())
	}
}

func (g *guiState) onLButtonDown(x, y int32) {
	if g.copyLogAt(x, y) {
		g.jobCopyLog()
		return
	}
	// State-changing controls are locked while a job runs (P0-7):
	// Stop/Ping/switch/Update mid-AutoFix could stop the core or undo
	// the fence/env under a half-applied run.
	g.mu.Lock()
	running := g.running
	g.mu.Unlock()
	if running {
		return
	}
	if g.toolsToggleAt(x, y) {
		g.toolsExpanded = !g.toolsExpanded
		g.hover = -1
		g.pressed = -1
		g.clampScroll()
		g.invalidateAll()
		return
	}
	if g.pingAt(x, y) {
		g.jobPing()
		return
	}
	if g.stopAt(x, y) {
		g.jobStop()
		return
	}
	{
		lay := g.layout()
		fx := float32(x) - lay.offX
		thumb := gdipRectF{lay.scrollBarX - g.sc(4), lay.thumbY, g.sc(14), lay.thumbH}
		if lay.maxScroll > 0 && pointIn(fx, float32(y), thumb) {
			g.scrollDrag = true
			g.dragStartY = float32(y)
			g.dragStartS = g.scrollY
			procSetCapture.Call(g.hwnd)
			return
		}
	}
	if g.switchAt(x, y) {
		g.toggleInternalProxy()
		return
	}
	if g.updateAt(x, y) {
		g.jobUpdate()
		return
	}
	if g.langAt(x, y) {
		g.langPressed = true
		g.focus = langFocusIndex
		procSetCapture.Call(g.hwnd)
		g.invalidateAll()
		return
	}
	if li := g.linkAt(x, y); li >= 0 {
		g.pressedLink = li
		procSetCapture.Call(g.hwnd)
		g.invalidateAll()
		return
	}
	{
		lay := g.layout()
		fx := float32(x) - lay.offX
		bar := gdipRectF{lay.scrollBarX - g.sc(6), lay.cardViewY, g.sc(18), lay.cardViewH}
		if hov := lay.maxScroll > 0 && pointIn(fx, float32(y), bar); hov != g.scrollHover {
			g.scrollHover = hov
			g.invalidateAll()
		}
	}
	idx := g.buttonAt(x, y)
	if idx >= 0 {
		g.pressed = idx
		g.focus = idx
		procSetCapture.Call(g.hwnd)
		g.invalidateAll()
	}
}

func (g *guiState) onLButtonUp(x, y int32) {
	procReleaseCap.Call()
	if g.scrollDrag {
		g.scrollDrag = false
		return
	}
	if g.langPressed {
		wasLang := g.langAt(x, y)
		g.langPressed = false
		g.invalidateAll()
		if wasLang {
			g.toggleLang()
		}
		return
	}
	if g.pressedLink >= 0 {
		li := g.linkAt(x, y)
		wasLink := g.pressedLink
		g.pressedLink = -1
		g.invalidateAll()
		if li == wasLink {
			openURL(footerLinks[li].url)
		}
		return
	}
	{
		lay := g.layout()
		fx := float32(x) - lay.offX
		bar := gdipRectF{lay.scrollBarX - g.sc(6), lay.cardViewY, g.sc(18), lay.cardViewH}
		if hov := lay.maxScroll > 0 && pointIn(fx, float32(y), bar); hov != g.scrollHover {
			g.scrollHover = hov
			g.invalidateAll()
		}
	}
	idx := g.buttonAt(x, y)
	was := g.pressed
	g.pressed = -1
	g.invalidateAll()
	if idx >= 0 && idx == was {
		g.activate(idx)
	}
}

// langFocusIndex is the Tab stop after the last button: the EN/فا chip.
const langFocusIndex = 8

func (g *guiState) onKeyDown(vk uint32) {
	switch vk {
	case keyTab:
		shift, _, _ := user32G.NewProc("GetKeyState").Call(keyShift)
		stops := len(buttons) + 1
		if int16(shift) < 0 {
			g.focus = (g.focus + stops - 1) % stops
		} else {
			g.focus = (g.focus + 1) % stops
		}
		g.invalidateAll()
	case keyReturn, keySpace:
		if g.focus == langFocusIndex {
			g.toggleLang()
		} else {
			g.activate(g.focus)
		}
	}
}

// --- layout ---

type layout struct {
	w, h        float32 // content column size (centered in the window)
	offX        float32 // window-space x offset of the content column
	winW        float32
	rtl         bool
	statusCardH float32
	langRect    gdipRectF
	dollX       float32
	dollY       float32
	dollSize    float32
	titleX      float32
	stateChipX  float32
	stateChipY  float32
	stateChipW  float32
	stateChipH  float32
	statusY     float32
	primaryY    float32
	gridY       float32
	cardY       float32
	cardH       float32
	rowH        float32
	verdictY    float32
	verdictH    float32
	footerY     float32
	linkY       float32
	btnRects        [8]gdipRectF
	toolsToggleRect gdipRectF
	switchRect      gdipRectF
	updateRect  gdipRectF
	pingRect    gdipRectF
	copyLogRect gdipRectF
	stopRect    gdipRectF
	linkRects   [5]gdipRectF
	// Progress-card scroll geometry.
	cardViewY  float32 // viewport top (below the card title)
	cardViewH  float32
	contentH   float32 // rows + verdict banner inside the card
	maxScroll  float32
	scrollBarX float32
	thumbY     float32
	thumbH     float32
}

// footerLinks are the community/support links in the footer row. Clicks
// open the default browser; the app itself makes no network request for
// them, so the fence philosophy is untouched. URLs are compile-time
// constants and every destination is live.
var footerLinks = []struct {
	url string
}{
	{"https://github.com/dalroot/muse-cleaner"},
	{"https://dalroot.github.io/muse-cleaner-site/#donate"},
	{"https://t.me/dallrep"},
	{"https://x.com/musepersian"},
	{"https://dalroot.github.io/muse-cleaner-site/"},
}

func openURL(url string) {
	procShellExecute.Call(0, uintptr(unsafe.Pointer(wstr("open"))),
		uintptr(unsafe.Pointer(wstr(url))), 0, 0, 1 /*SW_SHOWNORMAL*/)
}

var handCursorHandle uintptr

func handCursor() uintptr {
	if handCursorHandle == 0 {
		handCursorHandle, _, _ = procLoadCursor.Call(0, 32649 /*IDC_HAND*/)
	}
	return handCursorHandle
}

var buttons = []struct {
	id int
}{
	{0},
	{1},
	{2},
	{3},
	{4},
	{5},
	{6},
	{7},
}

func (g *guiState) layout() layout {
	var rc winRect
	procGetClientRect.Call(g.hwnd, uintptr(unsafe.Pointer(&rc)))
	winW := float32(rc.R)
	h := float32(rc.B)
	s := g.sc
	pad := s(18)
	// Responsive: content column capped and centered; the progress card
	// absorbs extra height. Nothing stretches edge-to-edge fullscreen.
	w := winW
	if maxW := s(maxContentW); w > maxW {
		w = maxW
	}
	lay := layout{w: w, h: h, rtl: rtl(), winW: winW, offX: (winW - w) / 2}
	lay.dollY = s(16)
	lay.dollSize = s(82)
	lay.stateChipY = s(72)
	lay.stateChipW = s(170)
	lay.stateChipH = s(22)
	lay.statusY = s(112)
	lay.statusCardH = s(34)
	lay.primaryY = s(212)
	if lay.rtl {
		// Persian status cards stack label over value, so the row is
		// taller and everything below shifts down; the progress card
		// absorbs the difference.
		lay.statusCardH = s(42)
		lay.primaryY = s(220)
		lay.dollX = w - pad - lay.dollSize
		lay.titleX = s(168)
		lay.stateChipX = w - pad - lay.dollSize - s(14) - lay.stateChipW
		lay.langRect = gdipRectF{pad, s(46), s(66), s(22)}
	} else {
		lay.dollX = pad
		lay.titleX = pad + s(96)
		lay.stateChipX = lay.titleX
		lay.langRect = gdipRectF{w - pad - s(66), s(46), s(66), s(22)}
	}
	lay.toolsToggleRect = gdipRectF{pad, lay.primaryY + s(58), w - 2*pad, s(28)}
	lay.gridY = lay.toolsToggleRect.Y + lay.toolsToggleRect.H + s(8)
	if g.toolsExpanded {
		lay.cardY = lay.gridY + 2*s(46) + s(46) // below 3x2 grid + report button
	} else {
		lay.cardY = lay.toolsToggleRect.Y + lay.toolsToggleRect.H + s(10)
	}
	// Beta switch row between status cards and primary button, and the
	// update button under the language chip (approved preview layout).
	lay.switchRect = gdipRectF{pad, lay.statusY + lay.statusCardH + s(8), w - 2*pad, s(40)}
	if lay.rtl {
		lay.updateRect = gdipRectF{pad, s(74), s(96), s(26)}
	} else {
		lay.updateRect = gdipRectF{w - pad - s(96), s(74), s(96), s(26)}
	}
	// Ping/Stop pills inside the switch row, next to the track. They are
	// only drawn/hit-tested while the internal proxy switch is ON.
	{
		pillW, pillH := s(64), s(28)
		pillY := lay.switchRect.Y + (lay.switchRect.H-pillH)/2
		if lay.rtl {
			lay.stopRect = gdipRectF{pad + s(14) + s(52) + s(8), pillY, pillW, pillH}
			lay.pingRect = gdipRectF{lay.stopRect.X + pillW + s(8), pillY, pillW, pillH}
		} else {
			lay.pingRect = gdipRectF{w - pad - s(14) - s(52) - s(8) - pillW, pillY, pillW, pillH}
			lay.stopRect = gdipRectF{lay.pingRect.X - s(8) - pillW, pillY, pillW, pillH}
		}
	}
	// Bottom-anchored: link row + footer sentence fixed below the card;
	// the verdict banner is the last item INSIDE the scrollable card.
	// Footer block is reserved first (note + links + bottom padding) so
	// the card can never overlap or clip it at any window height.
	lay.linkY = h - s(32)
	lay.footerY = lay.linkY - s(24)
	lw := (w - 2*pad) / float32(len(footerLinks))
	for i := range footerLinks {
		lay.linkRects[i] = gdipRectF{pad + float32(i)*lw, lay.linkY - s(2), lw, s(20)}
	}
	// Fixed log box: card height is footer-anchored and never grows
	// with content; rows+verdict scroll inside it. Copy-log pill sits
	// in the card header, opposite the title.
	if lay.rtl {
		lay.copyLogRect = gdipRectF{pad + s(12), lay.cardY + s(5), s(84), s(22)}
	} else {
		lay.copyLogRect = gdipRectF{w - pad - s(12) - s(84), lay.cardY + s(5), s(84), s(22)}
	}
	lay.cardH = lay.footerY - s(12) - lay.cardY
	if lay.cardH < s(120) {
		lay.cardH = s(120)
	}
	// Fixed row height; long details wrap under the label instead of
	// being truncated, and the card scrolls when content exceeds it.
	lay.rowH = s(38)
	lay.cardViewY = lay.cardY + s(30)
	lay.cardViewH = lay.cardH - s(38)
	g.mu.Lock()
	nSteps := len(g.steps)
	verdictText := g.verdict
	g.mu.Unlock()
	// Verdict banner grows with the multi-section verdict (headline +
	// one line per section, wrapped); the card scrolls to reveal it.
	lines := 0
	for _, ln := range strings.Split(verdictText, "\n") {
		n := len([]rune(ln)) / 52
		lines += n + 1
	}
	lay.verdictH = s(48)
	if h := s(float32(16 + lines*17)); h > lay.verdictH {
		lay.verdictH = h
	}
	lay.contentH = float32(nSteps)*lay.rowH + lay.verdictH + s(16) // rows + verdict banner
	lay.maxScroll = lay.contentH - lay.cardViewH
	if lay.maxScroll < 0 {
		lay.maxScroll = 0
	}
	lay.verdictY = lay.cardViewY + float32(nSteps)*lay.rowH + s(8) // content space
	// Scrollbar geometry (thumb inside the card edge).
	lay.scrollBarX = w - pad - s(10)
	if lay.rtl {
		lay.scrollBarX = pad + s(4)
	}
	if lay.contentH > 0 {
		lay.thumbH = lay.cardViewH * lay.cardViewH / lay.contentH
	}
	if lay.thumbH < s(36) {
		lay.thumbH = s(36)
	}
	if lay.thumbH > lay.cardViewH {
		lay.thumbH = lay.cardViewH
	}
	scroll := g.scrollY
	if scroll > lay.maxScroll {
		scroll = lay.maxScroll
	}
	if lay.maxScroll > 0 {
		lay.thumbY = lay.cardViewY + (lay.cardViewH-lay.thumbH)*scroll/lay.maxScroll
	} else {
		lay.thumbY = lay.cardViewY
	}
	// Buttons: primary full width; grid 3x2; report full width below.
	lay.btnRects[0] = gdipRectF{pad, lay.primaryY, w - 2*pad, s(50)}
	gw := (w - 2*pad - 2*s(8)) / 3
	for i := 0; i < 6; i++ {
		col := float32(i % 3)
		row := float32(i / 3)
		lay.btnRects[i+1] = gdipRectF{pad + col*(gw+s(8)), lay.gridY + row*s(46), gw, s(38)}
	}
	lay.btnRects[7] = gdipRectF{pad, lay.gridY + 2*s(46), w - 2*pad, s(38)}
	if lay.rtl {
		// Mirror hit rects with the visuals so clicks land where the
		// buttons are drawn.
		for i := range lay.btnRects {
			r := &lay.btnRects[i]
			r.X = w - r.X - r.W
		}
		for i := range lay.linkRects {
			r := &lay.linkRects[i]
			r.X = w - r.X - r.W
		}
	}
	return lay
}

// langAt reports whether the point is on the EN/فا language chip.
func (g *guiState) langAt(x, y int32) bool {
	lay := g.layout()
	r := lay.langRect
	fx, fy := float32(x)-lay.offX, float32(y)
	return fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H
}

func (g *guiState) switchAt(x, y int32) bool {
	lay := g.layout()
	r := lay.switchRect
	fx, fy := float32(x)-lay.offX, float32(y)
	if !internalProxyEnabled() {
		return fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H
	}
	// Ping/Stop pills own their area; the rest of the row toggles.
	if pointIn(fx, fy, lay.pingRect) || pointIn(fx, fy, lay.stopRect) {
		return false
	}
	return fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H
}

func pointIn(fx, fy float32, r gdipRectF) bool {
	return fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H
}

func (g *guiState) copyLogAt(x, y int32) bool {
	lay := g.layout()
	return pointIn(float32(x)-lay.offX, float32(y), lay.copyLogRect)
}

// jobCopyLog copies the full run log (last-run.log) to the clipboard without
// blocking the UI thread (native Win32 CF_UNICODETEXT clipboard).
func (g *guiState) jobCopyLog() {
	go func() {
		data, err := os.ReadFile(runLogPath())
		if err != nil || len(data) == 0 {
			_, steps, verdict, _, _, _, _ := g.snapshot()
			var b strings.Builder
			for _, st := range steps {
				b.WriteString(st.label + " " + st.detail + "\n")
			}
			b.WriteString(verdict)
			data = []byte(b.String())
		}
		// Cap clipboard payload to the latest 128 KB so huge historic logs stay instant.
		if len(data) > 128*1024 {
			data = data[len(data)-128*1024:]
		}
		if err := report.CopyToClipboard(string(data)); err != nil {
			g.setVerdict("Copy failed: "+err.Error(), 2)
			return
		}
		g.setVerdict(S().LogCopied, 1)
	}()
}

func (g *guiState) pingAt(x, y int32) bool {
	if !internalProxyEnabled() {
		return false
	}
	lay := g.layout()
	return pointIn(float32(x)-lay.offX, float32(y), lay.pingRect)
}

func (g *guiState) stopAt(x, y int32) bool {
	if !internalProxyEnabled() {
		return false
	}
	lay := g.layout()
	return pointIn(float32(x)-lay.offX, float32(y), lay.stopRect)
}

// clampScroll keeps the progress-card offset in range.
func (g *guiState) clampScroll() {
	lay := g.layout()
	if g.scrollY > lay.maxScroll {
		g.scrollY = lay.maxScroll
	}
	if g.scrollY < 0 {
		g.scrollY = 0
	}
}

// scrollToStep brings step i into the card viewport (auto-follow).
func (g *guiState) scrollToStep(i int) {
	lay := g.layout()
	top := float32(i) * lay.rowH
	if top < g.scrollY {
		g.scrollY = top
	} else if top+lay.rowH > g.scrollY+lay.cardViewH {
		g.scrollY = top + lay.rowH - lay.cardViewH
	}
	g.clampScroll()
}

// scrollToBottom reveals the verdict banner at the end of the card.
func (g *guiState) scrollToBottom() {
	g.scrollY = g.layout().maxScroll
}

func (g *guiState) updateAt(x, y int32) bool {
	lay := g.layout()
	r := lay.updateRect
	fx, fy := float32(x)-lay.offX, float32(y)
	return fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H
}

// linkAt returns the footer link under the point, or -1. Links stay
// clickable while a job runs: they only open the browser.
func (g *guiState) linkAt(x, y int32) int {
	lay := g.layout()
	fx, fy := float32(x)-lay.offX, float32(y)
	for i, r := range lay.linkRects {
		if fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H {
			return i
		}
	}
	return -1
}

func (g *guiState) toolsToggleAt(x, y int32) bool {
	lay := g.layout()
	return pointIn(float32(x)-lay.offX, float32(y), lay.toolsToggleRect)
}

func (g *guiState) buttonAt(x, y int32) int {
	g.mu.Lock()
	running := g.running
	g.mu.Unlock()
	if running {
		return -1
	}
	lay := g.layout()
	fx, fy := float32(x)-lay.offX, float32(y)
	limit := len(lay.btnRects)
	if !g.toolsExpanded {
		limit = 1
	}
	for i := 0; i < limit; i++ {
		r := lay.btnRects[i]
		if fx >= r.X && fx < r.X+r.W && fy >= r.Y && fy < r.Y+r.H {
			return i
		}
	}
	return -1
}

// --- painting ---

func (g *guiState) cachedBrush(color uint32) uintptr {
	if g.brushCache == nil {
		g.brushCache = make(map[uint32]uintptr, 32)
	}
	if b := g.brushCache[color]; b != 0 {
		return b
	}
	b := solidBrush(color)
	g.brushCache[color] = b
	return b
}

func (g *guiState) cachedStringFmt(flags, align uintptr) uintptr {
	if g.fmtCache == nil {
		g.fmtCache = make(map[uint32]uintptr, 16)
	}
	key := uint32(flags)<<4 | uint32(align&0xF)
	if sf := g.fmtCache[key]; sf != 0 {
		return sf
	}
	var sf uintptr
	gdipCreateStringFmt.Call(flags, 0, uintptr(unsafe.Pointer(&sf)))
	gdipSetFmtAlign.Call(sf, align)
	gdipSetFmtLineAlign.Call(sf, sfAlignCenter)
	g.fmtCache[key] = sf
	return sf
}

func (g *guiState) drawDoll(gr uintptr, lay layout, doll dollState) {
	s := g.sc
	circle := gdipRectF{lay.dollX, lay.dollY, lay.dollSize, lay.dollSize}
	peach := gradBrush(circle, cPeach1, cPeach2, gradModeForwardDiag)
	gdipFillEllipse.Call(gr, peach, f32(circle.X), f32(circle.Y), f32(circle.W), f32(circle.H))
	gdipDeleteBrush.Call(peach)
	ring := penOf(cPeachRing, s(1.5))
	gdipDrawEllipse.Call(gr, ring, f32(circle.X), f32(circle.Y), f32(circle.W), f32(circle.H))
	gdipDeletePen.Call(ring)
	if g.dollReady {
		if bmps := dollBitmaps[doll]; len(bmps) > 0 {
			frame := bmps[g.frame%len(bmps)]
			var clipPath uintptr
			gdipCreatePath.Call(0, uintptr(unsafe.Pointer(&clipPath)))
			gdipAddPathEllipse.Call(clipPath, f32(circle.X), f32(circle.Y), f32(circle.W), f32(circle.H))
			gdipSetClipPath.Call(gr, clipPath, 0)
			dw := s(76)
			dx := circle.X + (lay.dollSize-dw)/2
			dy := circle.Y + lay.dollSize - dw + s(4)
			gdipDrawImageRect.Call(gr, frame, f32(dx), f32(dy), f32(dw), f32(dw))
			gdipResetClip.Call(gr)
			gdipDeletePath.Call(clipPath)
		}
	}
}

func (g *guiState) paint(hdc uintptr, rcPaint [4]int32) {
	var rc winRect
	procGetClientRect.Call(g.hwnd, uintptr(unsafe.Pointer(&rc)))
	w, h := rc.R, rc.B
	if w <= 0 || h <= 0 {
		return
	}
	recreated := false
	if g.memDC == 0 || g.memW != w || g.memH != h {
		if g.memDC == 0 {
			g.memDC, _, _ = procCreateCompatDC.Call(hdc)
		}
		newBmp, _, _ := procCreateCompatBmp.Call(hdc, uintptr(w), uintptr(h))
		prev, _, _ := procSelectObj.Call(g.memDC, newBmp)
		if g.memBmp != 0 && prev == g.memBmp {
			procDeleteObject.Call(g.memBmp)
		}
		g.memBmp = newBmp
		g.memW, g.memH = w, h
		recreated = true
	}
	var gr uintptr
	if st, _, _ := gdipCreateFromHDC.Call(g.memDC, uintptr(unsafe.Pointer(&gr))); st != 0 || gr == 0 {
		return
	}
	gdipSetSmoothing.Call(gr, smoothingAntiAlias)
	gdipSetInterp.Call(gr, interpBilinear)
	gdipSetTextHint.Call(gr, textHintAntiAlias)

	lay := g.layout()
	// Fast path: if only the doll rectangle was invalidated (timer tick) and
	// the offscreen buffer is already valid, redraw ONLY the doll circle and
	// blit only that dirty rect.
	dollL := int32(lay.offX+lay.dollX) - 3
	dollT := int32(lay.dollY) - 3
	dollR := int32(lay.offX+lay.dollX+lay.dollSize) + 3
	dollB := int32(lay.dollY+lay.dollSize) + 3
	validPaintRect := rcPaint[2] > rcPaint[0] && rcPaint[3] > rcPaint[1]
	dollOnly := !recreated && validPaintRect &&
		rcPaint[0] >= dollL && rcPaint[1] >= dollT &&
		rcPaint[2] <= dollR && rcPaint[3] <= dollB

	if dollOnly {
		if off := lay.offX; off > 0 {
			gdipTranslate.Call(gr, f32(off), f32(0), 0)
		}
		bg := g.cachedBrush(cBg)
		gdipFillRect.Call(gr, bg, f32(lay.dollX-3), f32(lay.dollY-3), f32(lay.dollSize+6), f32(lay.dollSize+6))
		g.mu.Lock()
		doll := g.doll
		g.mu.Unlock()
		g.drawDoll(gr, lay, doll)
		gdipDeleteGraphics.Call(gr)
		procBitBlt.Call(hdc, uintptr(rcPaint[0]), uintptr(rcPaint[1]), uintptr(rcPaint[2]-rcPaint[0]), uintptr(rcPaint[3]-rcPaint[1]),
			g.memDC, uintptr(rcPaint[0]), uintptr(rcPaint[1]), srccopy)
		return
	}

	// Apply any auto-scroll requested by a job goroutine.
	g.mu.Lock()
	pending := g.pendingScrollStep
	g.pendingScrollStep = -1
	g.mu.Unlock()
	if pending == -2 {
		g.scrollToBottom()
	} else if pending >= 0 {
		g.scrollToStep(pending)
	}
	g.clampScroll()
	if off := lay.offX; off > 0 {
		gdipTranslate.Call(gr, f32(off), f32(0), 0)
	}
	g.drawScene(gr)
	gdipDeleteGraphics.Call(gr)
	if validPaintRect && !recreated {
		procBitBlt.Call(hdc, uintptr(rcPaint[0]), uintptr(rcPaint[1]), uintptr(rcPaint[2]-rcPaint[0]), uintptr(rcPaint[3]-rcPaint[1]),
			g.memDC, uintptr(rcPaint[0]), uintptr(rcPaint[1]), srccopy)
		return
	}
	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), g.memDC, 0, 0, srccopy)
}

// drawing helpers (UI thread)

func solidBrush(color uint32) uintptr {
	var b uintptr
	gdipCreateSolidFill.Call(uintptr(color), uintptr(unsafe.Pointer(&b)))
	return b
}

func gradBrush(rect gdipRectF, c1, c2 uint32, mode uintptr) uintptr {
	var b uintptr
	gdipCreateLineBrush.Call(uintptr(unsafe.Pointer(&rect)), uintptr(c1), uintptr(c2), mode, 0, uintptr(unsafe.Pointer(&b)))
	return b
}

func penOf(color uint32, width float32) uintptr {
	var p uintptr
	gdipCreatePen1.Call(uintptr(color), f32(width), unitPixel, uintptr(unsafe.Pointer(&p)))
	return p
}

func roundRectPath(x, y, w, h, r float32) uintptr {
	var path uintptr
	gdipCreatePath.Call(0, uintptr(unsafe.Pointer(&path)))
	d := 2 * r
	gdipAddPathArc.Call(path, f32(x), f32(y), f32(d), f32(d), f32(180), f32(90))
	gdipAddPathArc.Call(path, f32(x+w-d), f32(y), f32(d), f32(d), f32(270), f32(90))
	gdipAddPathArc.Call(path, f32(x+w-d), f32(y+h-d), f32(d), f32(d), f32(0), f32(90))
	gdipAddPathArc.Call(path, f32(x), f32(y+h-d), f32(d), f32(d), f32(90), f32(90))
	gdipClosePathFigure.Call(path)
	return path
}

func (g *guiState) fillRound(gr uintptr, x, y, w, h, r float32, brush uintptr) {
	path := roundRectPath(x, y, w, h, r)
	gdipFillPath.Call(gr, brush, path)
	gdipDeletePath.Call(path)
}

func (g *guiState) strokeRound(gr uintptr, x, y, w, h, r float32, pen uintptr) {
	path := roundRectPath(x, y, w, h, r)
	gdipDrawPath.Call(gr, pen, path)
	gdipDeletePath.Call(path)
}

func (g *guiState) drawCard(gr uintptr, x, y, w, h, r float32) {
	g.fillRound(gr, x, y+g.sc(3), w, h, r, g.cachedBrush(cShadow))
	g.fillRound(gr, x, y, w, h, r, g.cachedBrush(cCard))
}

func (g *guiState) text(gr uintptr, s string, fontName string, color uint32, rect gdipRectF, align uintptr, wrap bool) {
	font := g.fonts[fontName]
	if font == 0 {
		return
	}
	flags := uintptr(sfNoClip)
	if !wrap {
		flags |= sfNoWrap
	}
	if rtl() {
		// GDI+ shapes the joined script and orders embedded LTR runs
		// (IPs, versions) itself; Near/Far alignment follow direction.
		flags |= sfDirectionRTL
	}
	sf := g.cachedStringFmt(flags, align)
	brush := g.cachedBrush(color)
	gdipDrawString.Call(gr, uintptr(unsafe.Pointer(wstr(s))), ^uintptr(0), font, uintptr(unsafe.Pointer(&rect)), sf, brush)
}

func (g *guiState) measure(gr uintptr, s string, fontName string) float32 {
	font := g.fonts[fontName]
	if font == 0 {
		return 0
	}
	isRTL := rtl()
	dir := "L"
	if isRTL {
		dir = "R"
	}
	key := dir + "|" + fontName + "|" + fmt.Sprintf("%.2f", g.scale) + "|" + s
	if g.measureCache == nil {
		g.measureCache = make(map[string]float32, 128)
	} else if w, ok := g.measureCache[key]; ok {
		return w
	}
	mflags := uintptr(sfNoWrap | sfNoClip)
	if isRTL {
		mflags |= sfDirectionRTL
	}
	sf := g.cachedStringFmt(mflags, sfAlignNear)
	rect := gdipRectF{0, 0, 10000, 100}
	var box gdipRectF
	var fitted, lines int32
	gdipMeasureString.Call(gr, uintptr(unsafe.Pointer(wstr(s))), ^uintptr(0), font,
		uintptr(unsafe.Pointer(&rect)), sf, uintptr(unsafe.Pointer(&box)),
		uintptr(unsafe.Pointer(&fitted)), uintptr(unsafe.Pointer(&lines)))
	if len(g.measureCache) > 512 {
		g.measureCache = make(map[string]float32, 128)
	}
	g.measureCache[key] = box.W
	return box.W
}

// fitText truncates s with an ellipsis to fit maxW pixels.
func (g *guiState) fitText(gr uintptr, s string, fontName string, maxW float32) string {
	if g.measure(gr, s, fontName) <= maxW {
		return s
	}
	runes := []rune(s)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if g.measure(gr, string(runes[:mid])+"…", fontName) <= maxW {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(runes[:lo]) + "…"
}

func (g *guiState) drawScene(gr uintptr) {
	lay := g.layout()
	s := g.sc
	pad := s(18)
	status, steps, verdict, verdictK, progress, running, doll := g.snapshot()

	// Background.
	gdipFillRect.Call(gr, g.cachedBrush(cBg), f32(-lay.offX), f32(0), f32(lay.winW), f32(lay.h))

	// Header: doll circle.
	g.drawDoll(gr, lay, doll)

	// Title block.
	titleRight := lay.w - pad - lay.dollSize - s(14)
	titleW := lay.w - lay.titleX - s(120)
	if lay.rtl {
		titleW = titleRight - lay.titleX
	}
	if titleW < s(120) {
		titleW = s(120)
	}
	g.text(gr, S().AppTitle, "title", cInk, gdipRectF{lay.titleX, s(18), titleW, s(30)}, sfAlignNear, false)
	g.text(gr, S().Subtitle, "subtitle", cMuted, gdipRectF{lay.titleX, s(50), titleW, s(18)}, sfAlignNear, false)

	// State chip.
	stateLabel := S().StateIdle
	if running {
		stateLabel = S().StateWorking
	} else if doll == dollMilestone {
		stateLabel = S().StateCelebrating
	} else if verdictK == 2 {
		stateLabel = S().StateAttention
	}
	chipW := g.measure(gr, stateLabel, "chip") + s(30)
	chipX := lay.stateChipX
	if lay.rtl {
		chipX = titleRight - chipW
	}
	chipBg := solidBrush(cChipBg)
	g.fillRound(gr, chipX, lay.stateChipY, chipW, lay.stateChipH, lay.stateChipH/2, chipBg)
	gdipDeleteBrush.Call(chipBg)
	dotR := s(3.5)
	dotY := lay.stateChipY + lay.stateChipH/2
	if running && (g.frame/6)%2 == 0 {
		dotR = s(5)
	}
	dotCX := chipX + s(10)
	textX := chipX + s(18)
	if lay.rtl {
		dotCX = chipX + chipW - s(10)
		textX = chipX + s(4)
	}
	dot := solidBrush(cActive)
	gdipFillEllipse.Call(gr, dot, f32(dotCX-dotR), f32(dotY-dotR), f32(2*dotR), f32(2*dotR))
	gdipDeleteBrush.Call(dot)
	g.text(gr, stateLabel, "chip", cChipText, gdipRectF{textX, lay.stateChipY, chipW - s(22), lay.stateChipH}, sfAlignNear, false)

	// Version chip (top corner opposite the doll).
	verLabel := "v" + Version
	verW := g.measure(gr, verLabel, "chip") + s(20)
	verX := lay.w - s(18) - verW
	if lay.rtl {
		verX = pad
	}
	verBg := solidBrush(cVerBg)
	g.fillRound(gr, verX, s(18), verW, s(22), s(11), verBg)
	gdipDeleteBrush.Call(verBg)
	g.text(gr, verLabel, "chip", cCoralText, gdipRectF{verX, s(18), verW, s(22)}, sfAlignCenter, false)

	// Language chip: EN | فا, active side in coral.
	lr := lay.langRect
	langFill := cCard
	if g.langHover || g.langPressed {
		langFill = cBtnHover
	}
	lf := solidBrush(langFill)
	g.fillRound(gr, lr.X, lr.Y, lr.W, lr.H, lr.H/2, lf)
	gdipDeleteBrush.Call(lf)
	lp := penOf(cBtnBorder, s(1.5))
	g.strokeRound(gr, lr.X, lr.Y, lr.W, lr.H, lr.H/2, lp)
	gdipDeletePen.Call(lp)
	enColor, faColor := cMuted, cMuted
	if lay.rtl {
		faColor = cCoralText
	} else {
		enColor = cCoralText
	}
	halfW := lr.W / 2
	// Left half is EN, right half is فا in both directions.
	g.text(gr, "EN", "chip", enColor, gdipRectF{lr.X, lr.Y, halfW, lr.H}, sfAlignCenter, false)
	g.text(gr, "فا", "chip", faColor, gdipRectF{lr.X + halfW, lr.Y, halfW, lr.H}, sfAlignCenter, false)
	div := penOf(cBtnBorder, s(1))
	gdipDrawLine.Call(gr, div, f32(lr.X+halfW), f32(lr.Y+s(5)), f32(lr.X+halfW), f32(lr.Y+lr.H-s(5)))
	gdipDeletePen.Call(div)
	if g.focus == langFocusIndex {
		fp := penOf(cCoralText, s(2))
		g.strokeRound(gr, lr.X-s(3), lr.Y-s(3), lr.W+s(6), lr.H+s(6), lr.H/2+s(3), fp)
		gdipDeletePen.Call(fp)
	}

	// Status chips row.
	type chip struct {
		label string
		value string
		ok    bool
		ready bool
	}
	proxyLabel, proxyValue, proxyOK := S().StatusProxy, status.proxyText, status.proxyOK
	if internalProxyEnabled() {
		proxyLabel = S().InternalProxy
		if internalProxyRunning() {
			proxyValue, proxyOK = S().InternalProxyReady, true
		}
	}
	chips := []chip{
		{proxyLabel, proxyValue, proxyOK, status.ready},
		{S().StatusFirewall, status.fwText, status.fwOK, status.ready},
		{S().StatusMuse, status.exitText, status.exitOK, status.ready},
	}
	cw := (lay.w - 2*pad - 2*s(8)) / 3
	for i, c := range chips {
		x := pad + float32(i)*(cw+s(8))
		if lay.rtl {
			x = lay.w - pad - float32(i+1)*cw - float32(i)*s(8)
		}
		g.drawCard(gr, x, lay.statusY, cw, lay.statusCardH, s(12))
		dotColor, halo := cAmber, cAmberBg
		if c.ready && c.ok {
			dotColor, halo = cGreen, cGreenBg
		} else if c.ready && !c.ok {
			dotColor, halo = cRed, cRedBg
		}
		if lay.rtl {
			// Stacked: dot + label on the first line (from the right),
			// value under it so "پروکسی" and the IP both fit.
			cy := lay.statusY + s(13)
			haloB := solidBrush(halo)
			gdipFillEllipse.Call(gr, haloB, f32(x+cw-s(11)-s(7)), f32(cy-s(7)), f32(s(14)), f32(s(14)))
			gdipDeleteBrush.Call(haloB)
			dotB := solidBrush(dotColor)
			gdipFillEllipse.Call(gr, dotB, f32(x+cw-s(11)-s(4)), f32(cy-s(4)), f32(s(8)), f32(s(8)))
			gdipDeleteBrush.Call(dotB)
			g.text(gr, c.label, "status", cMuted, gdipRectF{x + s(6), lay.statusY + s(2), cw - s(26), s(20)}, sfAlignNear, false)
			val := g.fitText(gr, c.value, "statusBold", cw-s(16))
			g.text(gr, val, "statusBold", cInk, gdipRectF{x + s(8), lay.statusY + s(21), cw - s(16), s(19)}, sfAlignNear, false)
			continue
		}
		cy := lay.statusY + s(17)
		haloB := solidBrush(halo)
		gdipFillEllipse.Call(gr, haloB, f32(x+s(11)-s(7)), f32(cy-s(7)), f32(s(14)), f32(s(14)))
		gdipDeleteBrush.Call(haloB)
		dotB := solidBrush(dotColor)
		gdipFillEllipse.Call(gr, dotB, f32(x+s(11)-s(4)), f32(cy-s(4)), f32(s(8)), f32(s(8)))
		gdipDeleteBrush.Call(dotB)
		labelW := g.measure(gr, c.label, "status")
		g.text(gr, c.label, "status", cMuted, gdipRectF{x + s(24), lay.statusY, labelW + s(4), s(34)}, sfAlignNear, false)
		valX := x + s(28) + labelW
		val := g.fitText(gr, c.value, "statusBold", x+cw-valX-s(8))
		g.text(gr, val, "statusBold", cInk, gdipRectF{valX, lay.statusY, x + cw - valX - s(6), s(34)}, sfAlignNear, false)
	}

	// Beta: internal-proxy switch row (simple on/off, approved preview).
	{
		r := lay.switchRect
		g.drawCard(gr, r.X, r.Y, r.W, r.H, s(14))
		on := internalProxyEnabled()
		// Track on the side opposite the label start.
		trackW, trackH := s(52), s(26)
		trackY := r.Y + (r.H-trackH)/2
		var trackX float32
		if lay.rtl {
			trackX = r.X + s(14)
		} else {
			trackX = r.X + r.W - s(14) - trackW
		}
		trackColor := cBtnBorder
		if on {
			trackColor = cCoral1
		}
		tb := solidBrush(trackColor)
		g.fillRound(gr, trackX, trackY, trackW, trackH, trackH/2, tb)
		gdipDeleteBrush.Call(tb)
		knobR := s(10)
		knobCX := trackX + s(14)
		if on {
			knobCX = trackX + trackW - s(14)
		}
		kb := solidBrush(cWhite)
		gdipFillEllipse.Call(gr, kb, f32(knobCX-knobR), f32(r.Y+r.H/2-knobR), f32(2*knobR), f32(2*knobR))
		gdipDeleteBrush.Call(kb)
		labelX := r.X + s(16)
		labelW := r.W - trackW - s(44)
		if lay.rtl {
			labelX = trackX + trackW + s(12)
		}
		g.text(gr, S().InternalProxy, "button", cInk, gdipRectF{labelX, r.Y, labelW, r.H}, sfAlignNear, false)
		mainW := g.measure(gr, S().InternalProxy, "button")
		sub := S().InternalProxySub
		subW := g.measure(gr, sub, "status")
		subX := labelX + mainW + s(14)
		if lay.rtl {
			subX = labelX + labelW - mainW - s(14) - subW
		}
		if subX >= labelX && subX+subW < r.X+r.W-s(8) && !on {
			g.text(gr, sub, "status", cMuted, gdipRectF{subX, r.Y, subW + s(4), r.H}, sfAlignNear, false)
		}
		if on {
			g.mu.Lock()
			pBusy, pText, pKind := g.pingBusy, g.pingText, g.pingKind
			g.mu.Unlock()
			pingLabel := S().BtnPing
			pingFill, pingBdr, pingTxt := cBtnHover, cBtnHoverBdr, cCoralText
			if pBusy {
				pingLabel = "…"
				pingFill, pingBdr, pingTxt = cAmberBg, cAmber, cAmber
			} else if pText != "" {
				pingLabel = pText
				if pKind == 1 {
					pingFill, pingBdr, pingTxt = cGreenBg, cGreen, cGreen
				} else if pKind == 2 {
					pingFill, pingBdr, pingTxt = cRedBg, cRed, cRed
				}
			}
			for _, pill := range []struct {
				rect  gdipRectF
				label string
				fill  uint32
				bdr   uint32
				txt   uint32
			}{
				{lay.pingRect, pingLabel, pingFill, pingBdr, pingTxt},
				{lay.stopRect, S().BtnStop, cBtnHover, cBtnHoverBdr, cCoralText},
			} {
				g.fillRound(gr, pill.rect.X, pill.rect.Y, pill.rect.W, pill.rect.H, pill.rect.H/2, g.cachedBrush(pill.fill))
				pp := penOf(pill.bdr, s(1.5))
				g.strokeRound(gr, pill.rect.X, pill.rect.Y, pill.rect.W, pill.rect.H, pill.rect.H/2, pp)
				gdipDeletePen.Call(pp)
				g.text(gr, pill.label, "chip", pill.txt, pill.rect, sfAlignCenter, false)
			}
		}
	}

	// Beta: update button under the language chip.
	{
		r := lay.updateRect
		fb := solidBrush(cCard)
		g.fillRound(gr, r.X, r.Y, r.W, r.H, r.H/2, fb)
		gdipDeleteBrush.Call(fb)
		bp := penOf(cBtnBorder, s(1.5))
		g.strokeRound(gr, r.X, r.Y, r.W, r.H, r.H/2, bp)
		gdipDeletePen.Call(bp)
		g.text(gr, S().BtnUpdate, "chip", cCoralText, r, sfAlignCenter, false)
	}

	// Primary button.
	pr := lay.btnRects[0]
	primaryBrush := gradBrush(pr, cCoral1, cCoral2, gradModeForwardDiag)
	if running {
		gdipDeleteBrush.Call(primaryBrush)
		primaryBrush = solidBrush(cDisabledBg)
	}
	shadow := solidBrush(argb(70, 255, 95, 82))
	g.fillRound(gr, pr.X, pr.Y+s(4), pr.W, pr.H, s(15), shadow)
	gdipDeleteBrush.Call(shadow)
	g.fillRound(gr, pr.X, pr.Y, pr.W, pr.H, s(15), primaryBrush)
	gdipDeleteBrush.Call(primaryBrush)
	if running && progress > 0 {
		var clipPath uintptr
		clipPath = roundRectPath(pr.X, pr.Y, pr.W, pr.H, s(15))
		gdipSetClipPath.Call(gr, clipPath, 0)
		barB := solidBrush(cBarWhite)
		barX := pr.X
		if lay.rtl {
			barX = pr.X + pr.W*(1-progress)
		}
		gdipFillRect.Call(gr, barB, f32(barX), f32(pr.Y+pr.H-s(4)), f32(pr.W*progress), f32(s(4)))
		gdipDeleteBrush.Call(barB)
		gdipResetClip.Call(gr)
		gdipDeletePath.Call(clipPath)
	}
	primaryText := cWhite
	if running {
		primaryText = cDisabledTx
	}
	g.text(gr, buttonLabel(buttons[0].id), "primary", primaryText, pr, sfAlignCenter, false)
	if g.focus == 0 && !running {
		fp := penOf(cCoralText, s(2))
		g.strokeRound(gr, pr.X-s(3), pr.Y-s(3), pr.W+s(6), pr.H+s(6), s(17), fp)
		gdipDeletePen.Call(fp)
	}

	// Collapsible tools toggle bar.
	{
		tr := lay.toolsToggleRect
		tFill := cCard
		tBorder := cBtnBorder
		if g.toolsHover {
			tFill = cBtnHover
			tBorder = cBtnHoverBdr
		}
		g.fillRound(gr, tr.X, tr.Y, tr.W, tr.H, s(10), g.cachedBrush(tFill))
		tp := penOf(tBorder, s(1.2))
		g.strokeRound(gr, tr.X, tr.Y, tr.W, tr.H, s(10), tp)
		gdipDeletePen.Call(tp)
		tLabel := "More tools  ▾"
		if g.toolsExpanded {
			tLabel = "Hide tools  ▴"
		}
		if lay.rtl {
			tLabel = "ابزارهای پیشرفته  ▾"
			if g.toolsExpanded {
				tLabel = "بستن ابزارها  ▴"
			}
		}
		g.text(gr, tLabel, "chip", cMuted, tr, sfAlignCenter, false)
	}

	// Secondary buttons (shown only when expanded).
	for i := 1; i < len(buttons); i++ {
		if !g.toolsExpanded {
			break
		}
		r := lay.btnRects[i]
		fill := cCard
		border := cBtnBorder
		textColor := cCoralText
		if running {
			fill = cDisabledBg
			textColor = cDisabledTx
		} else if g.pressed == i {
			fill = cBtnHover
			border = cBtnHoverBdr
		} else if g.hover == i {
			fill = cBtnHover
			border = cBtnHoverBdr
		}
		fb := solidBrush(fill)
		g.fillRound(gr, r.X, r.Y, r.W, r.H, s(12), fb)
		gdipDeleteBrush.Call(fb)
		bp := penOf(border, s(1.5))
		g.strokeRound(gr, r.X, r.Y, r.W, r.H, s(12), bp)
		gdipDeletePen.Call(bp)
		g.text(gr, buttonLabel(buttons[i].id), "button", textColor, r, sfAlignCenter, false)
		if g.focus == i && !running {
			fp := penOf(cCoralText, s(2))
			g.strokeRound(gr, r.X-s(3), r.Y-s(3), r.W+s(6), r.H+s(6), s(14), fp)
			gdipDeletePen.Call(fp)
		}
	}

	// Progress card: fixed viewport, scrollable content (rows + verdict
	// banner as the last item). Nothing is truncated or removed; long
	// details wrap under their label.
	g.drawCard(gr, pad, lay.cardY, lay.w-2*pad, lay.cardH, s(15))
	titleCardX := pad + s(14)
	if lay.rtl {
		titleCardX = lay.w - pad - s(14) - s(200)
	}
	g.text(gr, S().ProgressTitle, "cardTitle", cFaint, gdipRectF{titleCardX, lay.cardY + s(8), s(200), s(16)}, sfAlignNear, false)
	{
		r := lay.copyLogRect
		b := solidBrush(cChipBg)
		g.fillRound(gr, r.X, r.Y, r.W, r.H, r.H/2, b)
		gdipDeleteBrush.Call(b)
		bp := penOf(cCoralText, s(1))
		g.strokeRound(gr, r.X, r.Y, r.W, r.H, r.H/2, bp)
		gdipDeletePen.Call(bp)
		g.text(gr, S().CopyLog, "detail", cCoralText, r, sfAlignCenter, false)
	}
	// Clip to the viewport, then draw content shifted by the scroll offset.
	gdipSetClipRect.Call(gr, f32(pad+s(2)), f32(lay.cardViewY), f32(lay.w-2*pad-s(4)), f32(lay.cardViewH), 0)
	rowH := lay.rowH
	for i, st := range steps {
		y := lay.cardViewY + float32(i)*rowH - g.scrollY
		if y+rowH < lay.cardViewY || y > lay.cardViewY+lay.cardViewH {
			continue
		}
		if i > 0 {
			sep := penOf(argb(255, 250, 240, 230), 1)
			gdipDrawLine.Call(gr, sep, f32(pad+s(14)), f32(y-s(1)), f32(lay.w-pad-s(14)), f32(y-s(1)))
			gdipDeletePen.Call(sep)
		}
		cx := pad + s(14) + s(9.5)
		if lay.rtl {
			cx = lay.w - pad - s(14) - s(9.5)
		}
		cy := y + s(14)
		iconR := s(9.5)
		switch st.state {
		case stepOK:
			b := solidBrush(cGreen)
			gdipFillEllipse.Call(gr, b, f32(cx-iconR), f32(cy-iconR), f32(2*iconR), f32(2*iconR))
			gdipDeleteBrush.Call(b)
			p := penOf(cWhite, s(2))
			gdipDrawLine.Call(gr, p, f32(cx-s(4.5)), f32(cy), f32(cx-s(1.5)), f32(cy+s(3.5)))
			gdipDrawLine.Call(gr, p, f32(cx-s(1.5)), f32(cy+s(3.5)), f32(cx+s(4.5)), f32(cy-s(3.5)))
			gdipDeletePen.Call(p)
		case stepFail:
			b := solidBrush(cRed)
			gdipFillEllipse.Call(gr, b, f32(cx-iconR), f32(cy-iconR), f32(2*iconR), f32(2*iconR))
			gdipDeleteBrush.Call(b)
			p := penOf(cWhite, s(2))
			gdipDrawLine.Call(gr, p, f32(cx-s(3.5)), f32(cy-s(3.5)), f32(cx+s(3.5)), f32(cy+s(3.5)))
			gdipDrawLine.Call(gr, p, f32(cx+s(3.5)), f32(cy-s(3.5)), f32(cx-s(3.5)), f32(cy+s(3.5)))
			gdipDeletePen.Call(p)
		case stepRun:
			b := solidBrush(cActive)
			gdipFillEllipse.Call(gr, b, f32(cx-iconR), f32(cy-iconR), f32(2*iconR), f32(2*iconR))
			gdipDeleteBrush.Call(b)
			wb := solidBrush(cWhite)
			for d := -1; d <= 1; d++ {
				gdipFillEllipse.Call(gr, wb, f32(cx+float32(d)*s(4.5)-s(1.3)), f32(cy-s(1.3)), f32(s(2.6)), f32(s(2.6)))
			}
			gdipDeleteBrush.Call(wb)
		default:
			b := solidBrush(cPendingBg)
			gdipFillEllipse.Call(gr, b, f32(cx-iconR), f32(cy-iconR), f32(2*iconR), f32(2*iconR))
			gdipDeleteBrush.Call(b)
			db := solidBrush(cFaint)
			gdipFillEllipse.Call(gr, db, f32(cx-s(1.6)), f32(cy-s(1.6)), f32(s(3.2)), f32(s(3.2)))
			gdipDeleteBrush.Call(db)
		}
		labelColor := cInk
		if st.state == stepPending {
			labelColor = cFaint
		}
		textX := pad + s(40)
		textW := lay.w - 2*pad - s(40) - s(26)
		if lay.rtl {
			textX = pad + s(26)
		}
		g.text(gr, st.label, "step", labelColor, gdipRectF{textX, y + s(2), textW, s(20)}, sfAlignNear, false)
		if st.detail != "" {
			g.text(gr, st.detail, "detail", cMuted, gdipRectF{textX, y + s(20), textW, s(16)}, sfAlignNear, true)
		}
	}
	// Verdict banner: last item inside the card flow.
	{
		vy := lay.verdictY - g.scrollY
		vBg, vText := cChipBg, cMuted
		if verdictK == 1 {
			vBg, vText = cVerdictGood, cVerdictGoodT
		} else if verdictK == 2 {
			vBg, vText = cVerdictBad, cVerdictBadT
		}
		vb := solidBrush(vBg)
		g.fillRound(gr, pad+s(10), vy, lay.w-2*pad-s(20), lay.verdictH, s(13), vb)
		gdipDeleteBrush.Call(vb)
		g.text(gr, verdict, "verdict", vText, gdipRectF{pad + s(24), vy, lay.w - 2*pad - s(48), lay.verdictH}, sfAlignNear, true)
	}
	gdipResetClip.Call(gr)
	// Slim rounded scrollbar, only when content overflows.
	if lay.maxScroll > 0 {
		// Fading scrollbar: a slim quiet thumb at rest (correct edge for
		// RTL/LTR), track + wider coral thumb only on hover/drag.
		active := g.scrollHover || g.scrollDrag
		barW := s(4)
		if active {
			barW = s(7)
			track := solidBrush(argb(90, 244, 224, 210))
			g.fillRound(gr, lay.scrollBarX, lay.cardViewY, barW, lay.cardViewH, barW/2, track)
			gdipDeleteBrush.Call(track)
		}
		thumbColor := argb(150, 232, 180, 165)
		if active {
			thumbColor = cCoral1
		}
		thumb := solidBrush(thumbColor)
		g.fillRound(gr, lay.scrollBarX, lay.thumbY, barW, lay.thumbH, barW/2, thumb)
		gdipDeleteBrush.Call(thumb)
	}

	// Footer sentence, then the community link row.
	g.text(gr, S().FooterNote, "footer", cFaint,
		gdipRectF{pad, lay.footerY, lay.w - 2*pad, s(16)}, sfAlignCenter, false)
	for i := range footerLinks {
		r := lay.linkRects[i]
		color := cMuted
		if g.linkHover == i || g.pressedLink == i {
			color = cCoralText
		}
		label := linkLabel(i)
		g.text(gr, label, "footer", color, r, sfAlignCenter, false)
		if g.linkHover == i {
			tw := g.measure(gr, label, "footer")
			ub := solidBrush(cCoralText)
			g.fillRound(gr, r.X+(r.W-tw)/2, r.Y+r.H-s(3), tw, s(1.5), s(0.75), ub)
			gdipDeleteBrush.Call(ub)
		}
	}
}

// --- jobs ---

// confirmCleanSession asks before Clean Session destroys the login
// session. It names what is deleted, that re-login is required, that
// a carrying session may not come back, and the backup/restore path.
// Default button is No: an accidental Enter must not delete a session.
func (g *guiState) confirmCleanSession() bool {
	const (
		mbYesNo       = 0x00000004
		mbIconWarning = 0x00000030
		mbDefButton2  = 0x00000100
		idYes         = 6
	)
	r, _, _ := procMessageBox.Call(g.hwnd,
		uintptr(unsafe.Pointer(wstr(S().VCleanConfirmBody))),
		uintptr(unsafe.Pointer(wstr(S().VCleanConfirmTitle))),
		uintptr(mbYesNo|mbIconWarning|mbDefButton2))
	return int(r) == idYes
}

func (g *guiState) activate(idx int) {
	g.mu.Lock()
	if g.running || idx < 0 || idx >= len(buttons) {
		g.mu.Unlock()
		return
	}
	g.mu.Unlock()
	if buttons[idx].id == 5 && !g.confirmCleanSession() {
		g.setVerdict(S().VCleanCancelled, 0)
		return
	}
	g.mu.Lock()
	if g.running {
		g.mu.Unlock()
		return
	}
	g.running = true
	g.doll = dollWorking
	g.dollTick = 0
	g.progress = 0
	g.verdict = S().VerdictWorking
	g.verdictK = 0
	g.mu.Unlock()
	g.postRefresh()
	id := buttons[idx].id
	go func() {
		runtime.LockOSThread()
		done := win32.InitCOMApartment()
		defer done()
		switch id {
		case 0:
			g.jobAutoFix()
		case 1:
			g.jobDoctor()
		case 2:
			g.jobVerify()
		case 3:
			g.jobPatch()
		case 4:
			g.jobClean(false)
		case 5:
			g.jobClean(true)
		case 6:
			g.jobRollback()
		case 7:
			g.jobReport()
		}
	}()
}

func (g *guiState) jobAutoFix() {
	resetWelcomeGate()
	g.setSteps(defaultSteps())
	rep, err := runAutoFix(func(ev stepEvent) {
		i := ev.Index - 1
		switch ev.State {
		case "run":
			g.setStep(i, stepRun, "")
			g.setProgress(float32(i) / 8)
		case "ok":
			g.setStep(i, stepOK, ev.Detail)
			g.setProgress(float32(i+1) / 8)
		case "fail":
			g.setStep(i, stepFail, ev.Detail)
			g.setProgress(float32(i+1) / 8)
		case "info":
			g.mu.Lock()
			if i >= 0 && i < len(g.steps) && g.steps[i].state != stepFail {
				g.steps[i].detail = ev.Detail
				if g.steps[i].state == stepRun {
					g.steps[i].state = stepOK
				}
			}
			g.mu.Unlock()
			g.postRefresh()
		}
	}, true)
	// Green only when every measurable section passes (connection,
	// gates via Analyze, environment, fence); server admission is
	// shown unknown in the section list either way.
	kind := 2
	success := false
	if rep.Green() && err == nil {
		kind = 1
		success = true
	} else if rep.Headline == headlineNoConns {
		kind = 0
	}
	text := renderAutoFixVerdictLocalized(rep)
	if err != nil && rep.Headline == "" {
		text = fmt.Sprintf(S().VAutoFixStopped, err.Error())
	}
	if err != nil {
		text += fmt.Sprintf(S().VFullLog, runLogPath())
	}
	g.setVerdict(text, kind)
	g.finishJob(success)
	if success {
		openWelcomeIfConfigured()
	}
}

func (g *guiState) jobDoctor() {
	g.setSteps([]stepRow{
		{label: S().DoctorPackage},
		{label: S().DoctorEndpoints},
		{label: S().DoctorVM},
	})
	g.setStep(0, stepRun, "")
	rep := doctor.Run(true, false)
	if rep.Package.PackageFullName == "" {
		g.setStep(0, stepFail, S().DPackageNotFound)
		g.setVerdict(S().VDoctorNoPackage, 2)
		g.finishJob(false)
		return
	}
	g.setStep(0, stepOK, fmt.Sprintf("%s · %s", rep.Package.PackageFullName, rep.Package.Status))
	g.setProgress(0.33)
	okCount, failCount, skipCount := 0, 0, 0
	firstFail := ""
	for _, ep := range rep.EndpointResults {
		switch {
		case ep.Class == "skipped":
			skipCount++
		case ep.Error != "" || ep.Class == "fail":
			failCount++
			if firstFail == "" {
				firstFail = ep.URL
			}
		default:
			okCount++
		}
	}
	switch {
	case skipCount > 0 && failCount == 0:
		g.setStep(1, stepFail, fmt.Sprintf(S().DSkippedNoProxy, num(skipCount)))
	case failCount == 0:
		g.setStep(1, stepOK, fmt.Sprintf(S().DOkCount, num(okCount), num(len(rep.EndpointResults))))
	default:
		g.setStep(1, stepFail, fmt.Sprintf(S().DFailedFirst, num(failCount), firstFail))
	}
	g.setProgress(0.66)
	funnel := rep.FunnelState
	if funnel == "" {
		funnel = S().DNotReported
	}
	g.setStep(2, stepOK, funnel)
	g.setProgress(1)
	switch {
	case skipCount > 0 && failCount == 0:
		g.setVerdict(S().VDoctorSkipped, 2)
		g.finishJob(false)
	case failCount == 0:
		g.setVerdict(S().VDoctorOK, 1)
		g.finishJob(true)
	default:
		g.setVerdict(S().VDoctorFail, 2)
		g.finishJob(false)
	}
}

func (g *guiState) jobVerify() {
	g.setSteps([]stepRow{
		{label: S().VerifyExit},
		{label: S().VerifyAudit},
	})
	g.setStep(0, stepRun, "")
	proxy.InvalidateDetectCache()
	proxyURL := ""
	tunMode := false
	betaMu.Lock()
	if betaServer != nil {
		proxyURL = betaServer.URL()
	}
	betaMu.Unlock()
	if proxyURL == "" {
		if tuns := proxy.DetectTUNAdapters(); len(tuns) > 0 {
			if geo, err := envsync.DetectExitGeoDirect(); err == nil && envsync.IsLaunchedMarket(geo.CountryCode) {
				tunMode = true
			}
		}
	}
	if proxyURL == "" && !tunMode {
		if detected := proxy.DetectLocalProxies(250 * time.Millisecond); len(detected) > 0 {
			proxyURL = detected[0].URL()
		}
	}
	if proxyURL == "" && !tunMode {
		g.setStep(0, stepFail, S().DNoProxy)
		g.setVerdict(S().VVerifyNoProxy, 2)
		g.finishJob(false)
		return
	}
	var geo *envsync.GeoProfile
	var err error
	if tunMode {
		geo, err = envsync.DetectExitGeoDirect()
	} else {
		geo, err = envsync.DetectExitGeo(proxyURL)
	}
	if err != nil {
		g.setStep(0, stepFail, S().DLookupFailed)
		g.setVerdict(S().VVerifyLookup, 2)
		g.finishJob(false)
		return
	}
	if !envsync.IsLaunchedMarket(geo.CountryCode) {
		g.setStep(0, stepFail, geo.CountryCode+" · "+geo.IP)
		g.setVerdict(S().VVerifyMarket, 2)
		g.finishJob(false)
		return
	}
	g.setStep(0, stepOK, fmt.Sprintf("%s · %s", geo.CountryCode, geo.IP))
	g.setProgress(0.5)
	g.setStep(1, stepRun, "")
	rep := pollAudit(proxyPortFromURL(proxyURL), 8*time.Second)
	if rep == nil {
		g.setStep(1, stepFail, S().DAuditError)
		g.setVerdict(S().VVerifyAudit, 2)
		g.finishJob(false)
		return
	}
	g.setProgress(1)
	switch {
	case len(rep.Bypass) > 0 && !tunMode:
		g.setStep(1, stepFail, fmt.Sprintf(S().DBypass, num(len(rep.Bypass))))
		g.setVerdict(S().VVerifyBypass, 2)
		g.finishJob(false)
	case tunMode && len(rep.Bypass) > 0:
		g.setStep(1, stepOK, fmt.Sprintf(S().DNoBypass, num(len(rep.Bypass))))
		g.setVerdict(S().VAllGood, 1)
		g.finishJob(true)
	case len(rep.Proxied) > 0:
		g.setStep(1, stepOK, fmt.Sprintf(S().DNoBypass, num(len(rep.Proxied))))
		g.setVerdict(S().VAllGood, 1)
		g.finishJob(true)
	default:
		g.setStep(1, stepFail, S().DNoConns)
		g.setVerdict(S().VNoConns, 0)
		g.finishJob(false)
	}
}

func (g *guiState) jobPatch() {
	g.setSteps([]stepRow{
		{label: S().PatchLocate},
		{label: S().PatchApply},
		{label: S().PatchVerify},
	})
	g.setStep(0, stepRun, "")
	loc, err := proxy.FindMuseInstallLocation()
	if err != nil {
		g.setStep(0, stepFail, S().DNotFound)
		g.setVerdict(fmt.Sprintf(S().VPatchFailed, err.Error()), 2)
		g.finishJob(false)
		return
	}
	// Analyze is the gate, not the version list: show the honest gate
	// counts for whatever Muse version is installed now, and refuse
	// before touching anything when a gate is missing/ambiguous.
	dirRep := patcher.AnalyzeDir(loc)
	g.setStep(0, stepOK, dirRep.Summary())
	g.setProgress(0.33)
	if dirRep.Verdict == patcher.VerdictBlocked {
		g.setStep(1, stepFail, S().DApplyFailed)
		g.setVerdict(fmt.Sprintf(S().VPatchFailed, dirRep.Summary()+": "+dirRep.BlockedDetail()), 2)
		g.finishJob(false)
		return
	}
	g.setStep(1, stepRun, "")
	rep, err := patcher.PatchUnpackedDir(loc, false)
	if err != nil {
		g.setStep(1, stepFail, S().DApplyFailed)
		g.setVerdict(fmt.Sprintf(S().VPatchFailed, err.Error()), 2)
		g.finishJob(false)
		return
	}
	g.setStep(1, stepOK, fmt.Sprintf(S().DMethods, num(rep.MethodsCount), num(len(rep.FilesPatched))))
	g.setProgress(0.66)
	g.setStep(2, stepRun, "")
	g.setProgress(1)
	if patcher.IsUnpackedPatched(loc) {
		// Legacy installs may still carry the suppressed
		// region-refusal presenter; that is not a green patch.
		if pres := patcher.CheckRegionRefusalPresenterDir(loc); pres.State == patcher.PresenterSuppressed {
			g.setStep(2, stepFail, S().DSetIncomplete)
			g.setVerdict(pres.Detail, 2)
			g.finishJob(false)
			return
		}
		g.setStep(2, stepOK, S().DFullSet)
		g.setVerdict(S().VPatchOK, 1)
		g.finishJob(true)
	} else {
		g.setStep(2, stepFail, S().DSetIncomplete)
		g.setVerdict(S().VPatchIncomplete, 2)
		g.finishJob(false)
	}
}

func (g *guiState) jobClean(session bool) {
	if session {
		g.setSteps([]stepRow{
			{label: S().CleanClose},
			{label: S().CleanBackupState},
			{label: S().CleanState},
		})
		g.setStep(0, stepRun, "")
		proxy.CloseMuse()
		g.setStep(0, stepOK, S().DTreeClosed)
		g.setProgress(0.33)
		g.setStep(1, stepRun, "")
		res, err := cleaner.SurgicalClean(cleaner.CleanOptions{Mode: cleaner.ModeSession, Backup: true})
		if err != nil {
			g.setStep(1, stepFail, S().DCleanFailed)
			g.setVerdict(fmt.Sprintf(S().VCleanSessionFail, err.Error()), 2)
			g.finishJob(false)
			return
		}
		g.setStep(1, stepOK, S().DZipped)
		g.setProgress(0.66)
		if len(res.SkippedPaths) > 0 {
			g.setStep(2, stepFail, fmt.Sprintf(S().DSkipped, num(len(res.SkippedPaths))))
			g.setVerdict(fmt.Sprintf(S().VCleanIncomplete, num(len(res.SkippedPaths))), 2)
			g.finishJob(false)
			return
		}
		g.setStep(2, stepOK, fmt.Sprintf(S().DPaths, num(len(res.RemovedPaths))))
		g.setProgress(1)
		if res.BackupDir != "" {
			g.setVerdict(fmt.Sprintf(S().VSessionCleanedBackup, res.BackupDir), 1)
		} else {
			g.setVerdict(S().VSessionCleaned, 1)
		}
		g.finishJob(true)
		return
	}
	g.setSteps([]stepRow{
		{label: S().CleanBackupCache},
		{label: S().CleanCache},
	})
	g.setStep(0, stepRun, "")
	res, err := cleaner.SurgicalClean(cleaner.CleanOptions{Mode: cleaner.ModeCache, Backup: true})
	if err != nil {
		g.setStep(0, stepFail, S().DCleanFailed)
		g.setVerdict(fmt.Sprintf(S().VCleanCacheFail, err.Error()), 2)
		g.finishJob(false)
		return
	}
	g.setStep(0, stepOK, S().DZipFirst)
	g.setProgress(0.5)
	if len(res.SkippedPaths) > 0 {
		g.setStep(1, stepFail, fmt.Sprintf(S().DSkipped, num(len(res.SkippedPaths))))
		g.setVerdict(fmt.Sprintf(S().VCleanIncomplete, num(len(res.SkippedPaths))), 2)
		g.finishJob(false)
		return
	}
	g.setStep(1, stepOK, S().DLoginPreserved)
	g.setProgress(1)
	g.setVerdict(S().VCacheCleaned, 1)
	g.finishJob(true)
}

func (g *guiState) jobRollback() {
	g.setSteps([]stepRow{
		{label: S().RollbackFirewall},
		{label: S().RollbackProxy},
		{label: S().RollbackTZ},
	})
	g.setStep(0, stepRun, "")
	parts := rollbackParts()
	byName := map[string]rollbackPart{}
	for _, p := range parts {
		byName[p.Name] = p
	}
	failed := false
	apply := func(i int, names ...string) {
		var notes []string
		for _, n := range names {
			if p, ok := byName[n]; ok {
				if p.Err != nil {
					g.setStep(i, stepFail, fmt.Sprintf(S().DPartFailed, n))
					failed = true
					return
				}
				notes = append(notes, p.Note)
			}
		}
		g.setStep(i, stepOK, strings.Join(notes, " · "))
	}
	apply(0, "Firewall off", "WER fence off")
	g.setProgress(0.33)
	apply(1, "System proxy restore", "User proxy environment restore")
	g.setProgress(0.66)
	apply(2, "Timezone/locale/GeoID restore", "Patch restore")
	g.setProgress(1)
	if failed {
		g.setVerdict(S().VRollbackErrors, 2)
		g.finishJob(false)
	} else {
		g.setVerdict(S().VRolledBack, 1)
		g.finishJob(true)
	}
}

// jobReport is the one-click troubleshooting button: full diagnostics,
// plain-language findings in the verdict, and the sanitized report copied
// to the clipboard and saved to a file the user can open/share.
func (g *guiState) jobReport() {
	text, findings := buildSupportReport()
	copied := report.CopyToClipboard(text) == nil
	path, saveErr := report.Save(text)
	verdict := fmt.Sprintf(S().VReportPrefix, localizeFinding(findings[0]))
	if copied {
		verdict += S().VReportCopied
	}
	if saveErr == nil {
		verdict += fmt.Sprintf(S().VReportSaved, path)
		_ = report.OpenFile(path)
	} else {
		verdict += "."
	}
	kind := 1
	if len(findings) > 1 || findings[0][:2] != "No" {
		kind = 2
	}
	g.setVerdict(verdict, kind)
	g.finishJob(kind == 1)
}
