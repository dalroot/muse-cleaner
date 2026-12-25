package internalproxy

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestPickExitForMarketsFiltersDisallowed(t *testing.T) {
	exits := []Exit{
		{Name: "il-fast", Host: "1.1.1.1", Port: 443, Country: "IL"},
		{Name: "de-ok", Host: "2.2.2.2", Port: 443, Country: "DE"},
	}
	probe := func(e Exit, _ time.Duration) (time.Duration, error) {
		if e.Name == "il-fast" {
			return 10 * time.Millisecond, nil
		}
		return 50 * time.Millisecond, nil
	}
	allowed := func(cc string) bool { return cc == "DE" }
	got, _, err := PickExitForMarketsWithProbe(exits, time.Second, allowed, probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Name != "de-ok" {
		t.Fatalf("got %q, want de-ok (IL should have been filtered out)", got.Name)
	}
}

func TestPickExitForMarketsAllDisallowedFailsClosed(t *testing.T) {
	exits := []Exit{
		{Name: "il-1", Host: "1.1.1.1", Port: 443, Country: "IL"},
		{Name: "ir-1", Host: "3.3.3.3", Port: 443, Country: "IR"},
	}
	allowed := func(cc string) bool { return cc == "US" }
	_, _, err := PickExitForMarketsWithProbe(exits, time.Second, allowed, func(Exit, time.Duration) (time.Duration, error) {
		return time.Millisecond, nil
	})
	if err == nil || !strings.Contains(err.Error(), "no exits in an allowed market") {
		t.Fatalf("expected fail-closed market error, got %v", err)
	}
}

func TestIdleConnSetsDeadlines(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ic := &idleConn{Conn: c1, idle: 40 * time.Millisecond}
	buf := make([]byte, 8)
	_, err := ic.Read(buf)
	if err == nil {
		t.Fatal("expected read timeout on idle pipe")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
}
