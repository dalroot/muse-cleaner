package main

import "testing"

func TestProxyPortFromURLNoHardcodedFallback(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"   ", 0},
		{"http://127.0.0.1", 0},
		{"http://127.0.0.1:7890", 7890},
		{"socks5://127.0.0.1:51234", 51234},
		{"socks5h://127.0.0.1:2080", 2080},
	}
	for _, tc := range cases {
		if got := proxyPortFromURL(tc.in); got != tc.want {
			t.Errorf("proxyPortFromURL(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
