package proxy

import "testing"

func TestBuildWebView2ArgsForLang(t *testing.T) {
	got, err := BuildWebView2ArgsFor("socks5h://127.0.0.1:10808", "en-GB")
	if err != nil {
		t.Fatal(err)
	}
	want := `--proxy-server=socks5://127.0.0.1:10808 --disable-background-networking --disable-component-update --disable-sync --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --lang=en-GB`
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got, _ := BuildWebView2ArgsFor("", "en-US"); got != "--lang=en-US" {
		t.Fatalf("lang-only = %q", got)
	}
	if got, _ := BuildWebView2ArgsFor("", ""); got != "" {
		t.Fatalf("empty = %q", got)
	}
	gotNoProxy, err := BuildWebView2ArgsWithOptions("", "en-GB", true)
	if err != nil {
		t.Fatal(err)
	}
	wantNoProxy := `--no-proxy-server --disable-background-networking --disable-component-update --disable-sync --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --lang=en-GB`
	if gotNoProxy != wantNoProxy {
		t.Fatalf("noProxy got %q\nwant %q", gotNoProxy, wantNoProxy)
	}
	for _, bad := range []string{"en-GB --disable-web-security", "en_GB", "fa-IR;rm", "--lang=fa", "e"} {
		if _, err := BuildWebView2ArgsFor("", bad); err == nil {
			t.Fatalf("lang %q must be rejected", bad)
		}
	}
}
