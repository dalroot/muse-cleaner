package internalproxy

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// fakeSSServer is a minimal Shadowsocks AEAD server for tests: it decrypts
// the target header, dials it, and relays. It proves our client framing
// against an independent implementation of the same spec.
func fakeSSServer(t *testing.T, method, password string) (Exit, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSS(c, method, password)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return Exit{Name: "test", Host: "127.0.0.1", Port: port, Method: method, Password: password},
		func() { ln.Close() }
}

func handleSS(c net.Conn, method, password string) {
	defer c.Close()
	n, _ := keyLen(method)
	salt := make([]byte, n)
	if _, err := io.ReadFull(c, salt); err != nil {
		return
	}
	rAEAD, err := subkey(method, password, salt)
	if err != nil {
		return
	}
	sc := &ssConn{Conn: c, rAEAD: rAEAD, rNonce: make([]byte, rAEAD.NonceSize())}
	// Read target header.
	head := make([]byte, 1)
	if _, err := io.ReadFull(sc, head); err != nil {
		return
	}
	var host string
	switch head[0] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(sc, b)
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		io.ReadFull(sc, lb)
		b := make([]byte, int(lb[0]))
		io.ReadFull(sc, b)
		host = string(b)
	default:
		return
	}
	pb := make([]byte, 2)
	io.ReadFull(sc, pb)
	port := int(binary.BigEndian.Uint16(pb))
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	// Server salt + write AEAD.
	ssalt := make([]byte, n)
	rand.Read(ssalt)
	wAEAD, err := subkey(method, password, ssalt)
	if err != nil {
		return
	}
	if _, err := c.Write(ssalt); err != nil {
		return
	}
	sc.wAEAD = wAEAD
	sc.wNonce = make([]byte, wAEAD.NonceSize())
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, sc); done <- struct{}{} }()
	go func() { io.Copy(sc, up); done <- struct{}{} }()
	<-done
}

func echoServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { ln.Close() }
}

func TestDialExitRoundTrip(t *testing.T) {
	for _, method := range []string{"chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm"} {
		exit, stop := fakeSSServer(t, method, "test-password")
		echoPort, stopEcho := echoServer(t)
		conn, err := DialExit(exit, "127.0.0.1", echoPort, 5*time.Second)
		if err != nil {
			t.Fatalf("%s dial: %v", method, err)
		}
		msg := []byte("hello isolated core")
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("%s write: %v", method, err)
		}
		buf := make([]byte, len(msg))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("%s read: %v", method, err)
		}
		if string(buf) != string(msg) {
			t.Fatalf("%s echo mismatch %q", method, buf)
		}
		conn.Close()
		stop()
		stopEcho()
	}
}

func TestSOCKS5LoopbackOnlyAndStop(t *testing.T) {
	exit, stop := fakeSSServer(t, "chacha20-ietf-poly1305", "pw")
	defer stop()
	echoPort, stopEcho := echoServer(t)
	defer stopEcho()
	srv, err := Start(exit)
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(srv.ln.Addr().String())
	if host != "127.0.0.1" {
		t.Fatalf("listener not loopback: %s", host)
	}
	c, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{0x05, 0x01, 0x00})
	resp := make([]byte, 2)
	io.ReadFull(c, resp)
	if resp[1] != 0x00 {
		t.Fatalf("socks auth reply %v", resp)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	c.Write(req)
	rep := make([]byte, 10)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks connect reply %v err %v", rep, err)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through socks: %q %v", buf, err)
	}
	c.Close()
	srv.Stop()
	if _, err := net.DialTimeout("tcp", srv.ln.Addr().String(), time.Second); err == nil {
		t.Fatal("listener still accepting after Stop")
	}
}

func TestPickExitSkipsDead(t *testing.T) {
	dead := Exit{Name: "dead", Host: "127.0.0.1", Port: 1, Method: "aes-256-gcm", Password: "pw"}
	slow := Exit{Name: "slow", Host: "127.0.0.1", Port: 2, Method: "aes-256-gcm", Password: "pw"}
	fast := Exit{Name: "fast", Host: "127.0.0.1", Port: 3, Method: "aes-256-gcm", Password: "pw"}
	probe := func(e Exit, _ time.Duration) (time.Duration, error) {
		switch e.Name {
		case "dead":
			return 0, errors.New("tls probe timeout")
		case "slow":
			return 800 * time.Millisecond, nil
		case "fast":
			return 200 * time.Millisecond, nil
		}
		return 0, errors.New("unknown exit")
	}
	best, _, err := PickExitWithProbe([]Exit{dead, slow, fast}, 3*time.Second, probe)
	if err != nil {
		t.Fatal(err)
	}
	if best.Name != "fast" {
		t.Fatalf("picked %q, want fast", best.Name)
	}
	if _, _, err := PickExitWithProbe([]Exit{dead}, time.Second, probe); err == nil {
		t.Fatal("expected error when all exits fail probe")
	}
}
