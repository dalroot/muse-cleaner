package proxy

import "testing"

func TestDirectUDP(t *testing.T) {
	rep := &VerifyReport{UDP: []ConnInfo{
		{Local: "127.0.0.1:5353"},
		{Local: "[::1]:5353"},
		{Local: "0.0.0.0:1234"},
		{Local: "192.168.1.5:1234"},
	}}
	if got := len(rep.DirectUDP()); got != 2 {
		t.Fatalf("DirectUDP=%d want 2", got)
	}
}
