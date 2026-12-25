// Package internalproxy is the beta's isolated proxy core: a minimal
// Shadowsocks AEAD client (stdlib only, no sing-box) behind a SOCKS5
// listener bound to 127.0.0.1 on an ephemeral port.
//
// Isolation contract (the whole point of this package):
//   - It never touches Windows settings: no TUN adapter, no system
//     proxy, no routes, no DNS, no registry, no admin rights.
//   - The listener is loopback-only, so nothing on the LAN can use it.
//   - It lives and dies with the app process; Stop closes the listener
//     and every tracked connection, leaving nothing behind.
//   - If it fails to start, the user's internet is exactly as before.
package internalproxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Exit is one Shadowsocks server (an "Ocean" exit). Password is a secret:
// never log an Exit.
type Exit struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
	Country  string `json:"country,omitempty"`
}

func (e Exit) addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// keyLen for the AEAD methods we support. Anything else is rejected so a
// bad config fails closed instead of silently downgrading.
func keyLen(method string) (int, error) {
	switch strings.ToLower(method) {
	case "chacha20-ietf-poly1305", "aes-256-gcm":
		return 32, nil
	case "aes-128-gcm":
		return 16, nil
	}
	return 0, fmt.Errorf("unsupported method %q", method)
}

// evpBytesToKey is the classic Shadowsocks password->key derivation.
func evpBytesToKey(password string, n int) []byte {
	var out, prev []byte
	for len(out) < n {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func newAEAD(method string, key []byte) (cipher.AEAD, error) {
	switch strings.ToLower(method) {
	case "chacha20-ietf-poly1305":
		return chachaAEAD(key)
	case "aes-256-gcm", "aes-128-gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	return nil, fmt.Errorf("unsupported method %q", method)
}

func subkey(method, password string, salt []byte) (cipher.AEAD, error) {
	n, err := keyLen(method)
	if err != nil {
		return nil, err
	}
	master := evpBytesToKey(password, n)
	derived, err := hkdf.Key(sha1.New, master, salt, "ss-subkey", n)
	if err != nil {
		return nil, err
	}
	return newAEAD(method, derived)
}

// ssConn is one encrypted Shadowsocks stream. Writes are chunked AEAD
// records (2-byte length record, then payload record); reads decrypt the
// same framing. Nonces are little-endian counters, per spec.
type ssConn struct {
	net.Conn
	wAEAD  cipher.AEAD
	rAEAD  cipher.AEAD
	wNonce []byte
	rNonce []byte
	rBuf   []byte
}

func incNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

func (c *ssConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 0x3FFF {
			chunk = chunk[:0x3FFF]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		sealed := c.wAEAD.Seal(nil, c.wNonce, lenBuf[:], nil)
		incNonce(c.wNonce)
		if _, err := c.Conn.Write(sealed); err != nil {
			return total, err
		}
		sealed = c.wAEAD.Seal(nil, c.wNonce, chunk, nil)
		incNonce(c.wNonce)
		if _, err := c.Conn.Write(sealed); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	for len(c.rBuf) == 0 {
		lenSealed := make([]byte, 2+c.rAEAD.Overhead())
		if _, err := io.ReadFull(c.Conn, lenSealed); err != nil {
			return 0, err
		}
		lenPlain, err := c.rAEAD.Open(nil, c.rNonce, lenSealed, nil)
		incNonce(c.rNonce)
		if err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(lenPlain) & 0x3FFF)
		payloadSealed := make([]byte, n+c.rAEAD.Overhead())
		if _, err := io.ReadFull(c.Conn, payloadSealed); err != nil {
			return 0, err
		}
		c.rBuf, err = c.rAEAD.Open(nil, c.rNonce, payloadSealed, nil)
		incNonce(c.rNonce)
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

// targetHeader encodes a SOCKS-style destination for Shadowsocks.
func targetHeader(host string, port int) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return append(append([]byte{0x01}, ip4...), byte(port>>8), byte(port))
		}
		return append(append([]byte{0x04}, ip.To16()...), byte(port>>8), byte(port))
	}
	return append(append([]byte{0x03, byte(len(host))}, host...), byte(port>>8), byte(port))
}

// DialExit opens an encrypted stream through exit to host:port.
func DialExit(exit Exit, host string, port int, timeout time.Duration) (net.Conn, error) {
	n, err := keyLen(exit.Method)
	if err != nil {
		return nil, err
	}
	raw, err := net.DialTimeout("tcp", exit.addr(), timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	salt := make([]byte, n)
	if _, err := rand.Read(salt); err != nil {
		raw.Close()
		return nil, err
	}
	wAEAD, err := subkey(exit.Method, exit.Password, salt)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(salt); err != nil {
		raw.Close()
		return nil, err
	}
	c := &ssConn{Conn: raw, wAEAD: wAEAD, wNonce: make([]byte, wAEAD.NonceSize())}
	if _, err := c.Write(targetHeader(host, port)); err != nil {
		raw.Close()
		return nil, err
	}
	// The server salt arrives with its first reply; read it lazily on
	// first Read by wrapping: do it now so a dead exit fails fast when
	// the caller probes, but only if data is already expected. Instead
	// return a conn whose Read performs the handshake first.
	return &lazySSConn{ssConn: c, exit: exit}, nil
}

type lazySSConn struct {
	*ssConn
	exit  Exit
	once  sync.Once
	hsErr error
}

func (c *lazySSConn) handshake() {
	n, _ := keyLen(c.exit.Method)
	salt := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		c.hsErr = err
		return
	}
	c.rAEAD, c.hsErr = subkey(c.exit.Method, c.exit.Password, salt)
	if c.hsErr == nil {
		c.rNonce = make([]byte, c.rAEAD.NonceSize())
	}
}

func (c *lazySSConn) Read(p []byte) (int, error) {
	c.once.Do(c.handshake)
	if c.hsErr != nil {
		return 0, c.hsErr
	}
	return c.ssConn.Read(p)
}

// Probe measures one exit by opening an encrypted stream to muse.ai:443
// and completing a real TLS handshake through the exit, bounded by timeout.
// Fail-closed: any dial error, timeout, EOF, or TLS/decrypt failure returns
// an error instead of treating timeouts as healthy.
func Probe(exit Exit, timeout time.Duration) (time.Duration, error) {
	const targetHost = "muse.ai"
	start := time.Now()
	conn, err := DialExit(exit, targetHost, 443, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: targetHost,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return 0, fmt.Errorf("tls probe to %s failed: %w", targetHost, err)
	}
	_ = tlsConn.Close()
	return time.Since(start), nil
}

// ProbeFunc probes a single exit and returns its measured latency or error.
type ProbeFunc func(exit Exit, timeout time.Duration) (time.Duration, error)

// PickExit probes every exit concurrently with the real TLS Probe and returns
// the fastest healthy one. All exits failing is an error (fail-closed).
func PickExit(exits []Exit, timeout time.Duration) (Exit, time.Duration, error) {
	return PickExitForMarketsWithProbe(exits, timeout, nil, Probe)
}

// PickExitForMarkets probes exits whose Country (when set) satisfies allowed
// and returns the fastest healthy one. Exits with an empty Country remain
// eligible until all configs carry country metadata.
func PickExitForMarkets(exits []Exit, timeout time.Duration, allowed func(country string) bool) (Exit, time.Duration, error) {
	return PickExitForMarketsWithProbe(exits, timeout, allowed, Probe)
}

// PickExitWithProbe probes every exit concurrently using probe and returns
// the fastest healthy one.
func PickExitWithProbe(exits []Exit, timeout time.Duration, probe ProbeFunc) (Exit, time.Duration, error) {
	return PickExitForMarketsWithProbe(exits, timeout, nil, probe)
}

// PickExitForMarketsWithProbe filters exits by allowed(e.Country) when both
// allowed and e.Country are non-empty, probes them concurrently, and returns
// the fastest healthy one.
func PickExitForMarketsWithProbe(exits []Exit, timeout time.Duration, allowed func(country string) bool, probe ProbeFunc) (Exit, time.Duration, error) {
	if len(exits) == 0 {
		return Exit{}, 0, errors.New("no exits configured")
	}
	var candidates []Exit
	for _, e := range exits {
		if allowed != nil && strings.TrimSpace(e.Country) != "" && !allowed(e.Country) {
			continue
		}
		candidates = append(candidates, e)
	}
	if len(candidates) == 0 {
		return Exit{}, 0, errors.New("no exits in an allowed market")
	}
	if probe == nil {
		probe = Probe
	}
	type res struct {
		exit Exit
		d    time.Duration
		err  error
	}
	ch := make(chan res, len(candidates))
	for _, e := range candidates {
		go func(e Exit) {
			d, err := probe(e, timeout)
			ch <- res{e, d, err}
		}(e)
	}
	var best *res
	var lastErr error
	for range candidates {
		r := <-ch
		if r.err != nil {
			lastErr = r.err
			continue
		}
		if best == nil || r.d < best.d {
			cp := r
			best = &cp
		}
	}
	if best == nil {
		return Exit{}, 0, fmt.Errorf("all exits failed: %w", lastErr)
	}
	return best.exit, best.d, nil
}

const maxConns = 256

// Server is the loopback SOCKS5 front-end for one chosen exit.
type Server struct {
	ln   net.Listener
	exit Exit
	sem  chan struct{}
	mu   sync.Mutex
	open map[net.Conn]struct{}
	done chan struct{}
	once sync.Once
}

// Start binds 127.0.0.1:0 (ephemeral) and serves until Stop. It changes
// no system state.
func Start(exit Exit) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		ln:   ln,
		exit: exit,
		sem:  make(chan struct{}, maxConns),
		open: map[net.Conn]struct{}{},
		done: make(chan struct{}),
	}
	go s.acceptLoop()
	return s, nil
}

// URL is the socks5:// address other local code should use.
func (s *Server) URL() string { return "socks5://" + s.ln.Addr().String() }

// Port is the loopback port (for the existing firewall fence).
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// ExitName is safe to display/log (never the password).
func (s *Server) ExitName() string { return s.exit.Name }

// Stop closes the listener and every live connection.
func (s *Server) Stop() {
	s.once.Do(func() {
		close(s.done)
		s.ln.Close()
		s.mu.Lock()
		for c := range s.open {
			c.Close()
		}
		s.mu.Unlock()
	})
}

func (s *Server) track(c net.Conn) {
	s.mu.Lock()
	s.open[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.open, c)
	s.mu.Unlock()
}

func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			c.Close() // at capacity: fail fast instead of unbounded goroutines
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		s.track(c)
		go func() {
			defer func() { _ = recover() }() // one bad conn never kills the core
			defer func() { <-s.sem }()
			defer s.untrack(c)
			defer c.Close()
			s.serveSOCKS(c)
		}()
	}
}

// serveSOCKS handles one SOCKS5 CONNECT (TCP, no-auth, loopback only).
func (s *Server) serveSOCKS(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	up, err := DialExit(s.exit, host, port, 10*time.Second)
	if err != nil {
		c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	s.track(up)
	defer s.untrack(up)
	defer up.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	// Apply a sliding idle deadline on both sides so a blackholed exit
	// cannot hold a slot in the 256-connection pool forever.
	const relayIdleTimeout = 5 * time.Minute
	rc := &idleConn{Conn: c, idle: relayIdleTimeout}
	ru := &idleConn{Conn: up, idle: relayIdleTimeout}
	done := make(chan struct{}, 2)
	go func() {
		defer func() { _ = recover() }()
		_, _ = io.Copy(ru, rc)
		done <- struct{}{}
	}()
	go func() {
		defer func() { _ = recover() }()
		_, _ = io.Copy(rc, ru)
		done <- struct{}{}
	}()
	<-done
	// Give the opposite direction a brief drain window before defer closes both.
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_ = up.SetDeadline(time.Now().Add(2 * time.Second))
	<-done
}

type idleConn struct {
	net.Conn
	idle time.Duration
}

func (ic *idleConn) Read(p []byte) (int, error) {
	if ic.idle > 0 {
		_ = ic.Conn.SetReadDeadline(time.Now().Add(ic.idle))
	}
	return ic.Conn.Read(p)
}

func (ic *idleConn) Write(p []byte) (int, error) {
	if ic.idle > 0 {
		_ = ic.Conn.SetWriteDeadline(time.Now().Add(ic.idle))
	}
	return ic.Conn.Write(p)
}
