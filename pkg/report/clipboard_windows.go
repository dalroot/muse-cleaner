//go:build windows

package report

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	cbUser32           = syscall.NewLazyDLL("user32.dll")
	cbKernel32         = syscall.NewLazyDLL("kernel32.dll")
	cbProcOpen         = cbUser32.NewProc("OpenClipboard")
	cbProcEmpty        = cbUser32.NewProc("EmptyClipboard")
	cbProcSetData      = cbUser32.NewProc("SetClipboardData")
	cbProcClose        = cbUser32.NewProc("CloseClipboard")
	cbProcGlobalAlloc  = cbKernel32.NewProc("GlobalAlloc")
	cbProcGlobalLock   = cbKernel32.NewProc("GlobalLock")
	cbProcGlobalUnlock = cbKernel32.NewProc("GlobalUnlock")
	cbProcGlobalFree   = cbKernel32.NewProc("GlobalFree")
	cbProcRtlMoveMem   = cbKernel32.NewProc("RtlMoveMemory")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// CopyToClipboard puts UTF-8 text on the Windows clipboard using native
// Win32 CF_UNICODETEXT — instant, zero child process, full Persian support.
func CopyToClipboard(text string) error {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\n", "\r\n")
	utf16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(utf16) * 2)
	hMem, _, err := cbProcGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed: %w", err)
	}
	ptr, _, _ := cbProcGlobalLock.Call(hMem)
	if ptr == 0 {
		cbProcGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	cbProcRtlMoveMem.Call(ptr, uintptr(unsafe.Pointer(&utf16[0])), byteLen)
	cbProcGlobalUnlock.Call(hMem)

	var opened uintptr
	for i := 0; i < 6; i++ {
		opened, _, _ = cbProcOpen.Call(0)
		if opened != 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if opened == 0 {
		cbProcGlobalFree.Call(hMem)
		return fmt.Errorf("clipboard busy")
	}
	defer cbProcClose.Call()
	cbProcEmpty.Call()
	r, _, err := cbProcSetData.Call(cfUnicodeText, hMem)
	if r == 0 {
		cbProcGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed: %w", err)
	}
	return nil
}
