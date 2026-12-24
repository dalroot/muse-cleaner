package proxy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// WebView2 browser arguments: proxy routing plus --lang so Chromium's
// UI language / Accept-Language match the synced globalization state
// instead of falling back to the Windows language list (which may still
// contain e.g. fa on a machine whose format locale was synced alone).

var webView2LangPattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?$`)

// ValidateWebView2Lang rejects anything that is not a plain BCP-47
// language[-REGION] tag, so a malformed locale can never smuggle extra
// browser switches into the policy value.
func ValidateWebView2Lang(lang string) error {
	if lang == "" {
		return nil
	}
	if !webView2LangPattern.MatchString(lang) {
		return fmt.Errorf("invalid WebView2 language tag %q", lang)
	}
	return nil
}

// BuildWebView2ArgsFor builds the additional-browser-arguments value for
// a proxy URL and language. Either may be empty; both empty yields "".
func BuildWebView2ArgsFor(proxyURL, lang string) (string, error) {
	if err := ValidateWebView2Lang(lang); err != nil {
		return "", err
	}
	var parts []string
	if wv := SanitizeWebView2Proxy(proxyURL); wv != "" {
		// Simple --proxy-server only. A former
		// --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
		// broke the embedded WebView2 page (user-verified 2026-12-23:
		// removing it and keeping plain socks5 let login complete);
		// do not re-add resolver rules here.
		parts = append(parts, "--proxy-server="+wv)
	}
	if lang != "" {
		parts = append(parts, "--lang="+lang)
	}
	return strings.Join(parts, " "), nil
}

// SetWebView2PerAppArgs writes the per-executable WebView2 policy for
// Muse.Root.exe (proxy + --lang). An empty value clears the policy.
// The write is verified by read-back; a mismatch is an error.
func SetWebView2PerAppArgs(proxyURL, lang string) error {
	val, err := BuildWebView2ArgsFor(proxyURL, lang)
	if err != nil {
		return err
	}
	if val == "" {
		ClearWebView2PerAppProxy()
		return nil
	}
	k, err := win32.CreateKey(win32.HKCU, webView2PolicyKey)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.WriteString("Muse.Root.exe", val); err != nil {
		return err
	}
	got, ok := k.ReadString("Muse.Root.exe")
	if !ok || got != val {
		return fmt.Errorf("WebView2 policy read-back %q, want %q", got, val)
	}
	return nil
}
