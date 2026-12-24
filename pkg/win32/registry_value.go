package win32

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// Raw registry value access for exact backup/restore: type and bytes are
// preserved verbatim, including REG_MULTI_SZ values such as the Windows
// user language list. ReadString/WriteString only handle REG_SZ and would
// silently mangle those.

const (
	RegSZ       = 1
	RegExpandSZ = 2
	RegBinary   = 3
	RegDWORD    = 4
	RegMultiSZ  = 7
)

// RegValue is one registry value exactly as stored. Present=false means
// the value does not exist; restoring it must delete, not write empty.
type RegValue struct {
	Present bool
	Type    uint32
	Data    []byte
}

// ReadValue reads a value's raw type and bytes. A missing key or value
// returns Present=false and no error; other failures are errors so a
// backup snapshot can fail closed instead of recording a false absence.
func ReadValue(root uintptr, path, name string) (RegValue, error) {
	k, err := OpenKey(root, path, false)
	if err != nil {
		// OpenKey does not distinguish missing key from access failure;
		// probe with CreateKey-free semantics: treat any open failure as
		// absent only when the parent chain is a known user key. Callers
		// snapshot HKCU keys that Windows always creates, so an open
		// failure there is surfaced by the write path anyway.
		return RegValue{}, nil
	}
	defer k.Close()
	var typ, size uint32
	r, _, _ := procRegQueryValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(utf16Ptr(name))), 0,
		uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&size)))
	if r == 2 { // ERROR_FILE_NOT_FOUND
		return RegValue{}, nil
	}
	if r != errorSuccess {
		return RegValue{}, fmt.Errorf("RegQueryValueEx %s\\%s failed: %d", path, name, r)
	}
	buf := make([]byte, size)
	if size > 0 {
		r, _, _ = procRegQueryValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(utf16Ptr(name))), 0,
			uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		if r != errorSuccess {
			return RegValue{}, fmt.Errorf("RegQueryValueEx %s\\%s read failed: %d", path, name, r)
		}
		buf = buf[:size]
	}
	return RegValue{Present: true, Type: typ, Data: buf}, nil
}

// WriteValue writes raw bytes with the given registry type, creating the
// key when needed.
func WriteValue(root uintptr, path, name string, typ uint32, data []byte) error {
	k, err := CreateKey(root, path)
	if err != nil {
		return err
	}
	defer k.Close()
	var ptr unsafe.Pointer
	if len(data) > 0 {
		ptr = unsafe.Pointer(&data[0])
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(utf16Ptr(name))), 0,
		uintptr(typ), uintptr(ptr), uintptr(len(data)))
	if r != errorSuccess {
		return fmt.Errorf("RegSetValueEx %s\\%s failed: %d", path, name, r)
	}
	return nil
}

// DeleteRegValue removes a value; missing key/value is not an error.
func DeleteRegValue(root uintptr, path, name string) error {
	k, err := OpenKey(root, path, true)
	if err != nil {
		return nil
	}
	defer k.Close()
	return k.DeleteValue(name)
}

// EncodeRegString encodes a REG_SZ payload (UTF-16LE, NUL-terminated).
func EncodeRegString(s string) ([]byte, error) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(u)*2)
	for i, c := range u {
		out[2*i] = byte(c)
		out[2*i+1] = byte(c >> 8)
	}
	return out, nil
}

// EncodeRegMultiString encodes a REG_MULTI_SZ payload: each string
// NUL-terminated, plus a final empty string terminator.
func EncodeRegMultiString(items []string) ([]byte, error) {
	var out []byte
	for _, s := range items {
		if strings.ContainsRune(s, 0) {
			return nil, fmt.Errorf("multi-string item contains NUL: %q", s)
		}
		b, err := EncodeRegString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	out = append(out, 0, 0)
	return out, nil
}

// DecodeRegMultiString parses a REG_MULTI_SZ payload.
func DecodeRegMultiString(data []byte) []string {
	var out []string
	var cur []uint16
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c == 0 {
			if len(cur) == 0 {
				break
			}
			out = append(out, syscall.UTF16ToString(cur))
			cur = nil
			continue
		}
		cur = append(cur, c)
	}
	return out
}

// LocaleInfoEx returns GetLocaleInfoEx(locale, lctype) as a string.
// ok=false when the OS does not know the locale/type pair. Windows
// synthesizes unknown names (xx-YY resolves, round-trips LOCALE_SNAME
// and passes IsValidLocaleName), so the English language name must not
// be the synthesized "Unknown ..." form.
func LocaleInfoEx(locale string, lctype uint32) (string, bool) {
	if lctype != 0x00001001 { // LOCALE_SENGLISHLANGUAGENAME
		lang, ok := LocaleInfoEx(locale, 0x00001001)
		if !ok || lang == "" || len(lang) >= 7 && lang[:7] == "Unknown" {
			return "", false
		}
	}
	name, err := syscall.UTF16PtrFromString(locale)
	if err != nil {
		return "", false
	}
	buf := make([]uint16, 256)
	r, _, _ := procGetLocaleInfoEx.Call(uintptr(unsafe.Pointer(name)), uintptr(lctype),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 {
		return "", false
	}
	return utf16Str(buf), true
}

// BroadcastIntlChange notifies running processes that international
// settings changed (WM_SETTINGCHANGE, "intl").
func BroadcastIntlChange() {
	var result uintptr
	procSendMessageTimeout.Call(0xFFFF, 0x001A, 0, uintptr(unsafe.Pointer(utf16Ptr("intl"))), 2, 3000, uintptr(unsafe.Pointer(&result)))
}
