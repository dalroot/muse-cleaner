// Package betaconfig fetches the beta's encrypted exit config.
//
// Design (approved by Jasmab 2026-12-22): no raw config inside the app.
// The app downloads an AES-256-GCM encrypted blob from our Worker first
// and falls back to the same blob on GitHub Pages, decrypts it in memory
// only, and never writes it to disk or logs it. The decryption key is
// split/obfuscated in the binary, which raises extraction cost but is
// not a vault: rotating the blob/key/exits server-side is the real
// revocation path, and it needs no app update.
package betaconfig

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/internalproxy"
)

// SigningPublicKeyHex holds the hex-encoded 32-byte Ed25519 public key once
// server-side signing is provisioned. When non-empty, Decrypt requires a valid
// Ed25519 signature on every config payload.
const SigningPublicKeyHex = ""

// Blob URLs, primary then fallback. Both serve the identical encrypted
// blob; neither contains anything readable without the key.
const (
	WorkerURL = "https://muse-ai.roozaneh.workers.dev/beta-config"
	PagesURL  = "https://dalroot.github.io/muse-cleaner-site/beta/config.enc"
	// JSDelivrURL serves the identical blob from the same repo via CDN;
	// second fallback when the Worker and Pages are both unreachable.
	JSDelivrURL = "https://cdn.jsdelivr.net/gh/dalroot/muse-cleaner-site@main/beta/config.enc"
)

// keyParts are XORed together at runtime. Split so a strings dump does
// not hand over the key in one piece.
var keyParts = [][32]byte{
	{0x3a, 0x91, 0x04, 0xc7, 0x5e, 0x22, 0xb8, 0x6d, 0x10, 0xf4, 0x87, 0x39, 0xac, 0x55, 0xe1, 0x0b, 0x6f, 0xd3, 0x48, 0x9a, 0x27, 0xbe, 0x61, 0x84, 0x0d, 0x72, 0xc9, 0x36, 0x5a, 0xf0, 0x1c, 0x93},
	{0x51, 0xe8, 0x7d, 0xa2, 0x19, 0x4c, 0x06, 0xbf, 0x73, 0x2a, 0xd5, 0x68, 0x9e, 0x31, 0x84, 0x57, 0x0c, 0x96, 0xeb, 0x40, 0x7f, 0x13, 0xda, 0x29, 0x60, 0x8b, 0xf2, 0x45, 0x1e, 0xa7, 0x6c, 0x08},
	{0x9c, 0x24, 0x58, 0x11, 0xe6, 0x7a, 0x3d, 0x80, 0x4f, 0xb1, 0x2e, 0x96, 0x07, 0xc4, 0x6a, 0x3b, 0x85, 0x1d, 0x72, 0xf9, 0x30, 0x5c, 0xa8, 0x64, 0x2f, 0x97, 0x0a, 0xd1, 0x48, 0x7e, 0x23, 0xb5},
}

func key() []byte {
	var k [32]byte
	for _, p := range keyParts {
		for i := range k {
			k[i] ^= p[i]
		}
	}
	h := sha256.Sum256(k[:])
	return h[:]
}

// Config is the decrypted payload. Exits carry secrets: never log it.
type Config struct {
	Version   int                  `json:"version"`
	ExpiresAt string               `json:"expiresAt,omitempty"`
	Signature string               `json:"sig,omitempty"`
	Exits     []internalproxy.Exit `json:"exits"`
}

// canonicalSignPayload returns the deterministic JSON bytes covered by Signature.
func (c Config) canonicalSignPayload() ([]byte, error) {
	unsigned := struct {
		Version   int                  `json:"version"`
		ExpiresAt string               `json:"expiresAt,omitempty"`
		Exits     []internalproxy.Exit `json:"exits"`
	}{
		Version:   c.Version,
		ExpiresAt: c.ExpiresAt,
		Exits:     c.Exits,
	}
	return json.Marshal(unsigned)
}

// Sign attaches an Ed25519 signature to the config payload.
func (c *Config) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid ed25519 private key length")
	}
	payload, err := c.canonicalSignPayload()
	if err != nil {
		return err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return nil
}

// Verify checks Ed25519 signature (when pub is provided), expiry (when ExpiresAt
// is set), and anti-rollback version floor (when minVersion > 0).
func (c Config) Verify(pub ed25519.PublicKey, now time.Time, minVersion int) error {
	if minVersion > 0 && c.Version < minVersion {
		return fmt.Errorf("config version %d is older than minimum %d (rollback rejected)", c.Version, minVersion)
	}
	if c.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
		if err != nil {
			return fmt.Errorf("invalid config expiresAt: %w", err)
		}
		if now.After(exp) {
			return fmt.Errorf("config expired at %s", c.ExpiresAt)
		}
	}
	if len(pub) > 0 {
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid ed25519 public key length")
		}
		if c.Signature == "" {
			return errors.New("config missing required Ed25519 signature")
		}
		sig, err := base64.StdEncoding.DecodeString(c.Signature)
		if err != nil {
			return fmt.Errorf("invalid config signature encoding: %w", err)
		}
		payload, err := c.canonicalSignPayload()
		if err != nil {
			return err
		}
		if !ed25519.Verify(pub, payload, sig) {
			return errors.New("config Ed25519 signature verification failed")
		}
	}
	return nil
}

// Encrypt packs a config for upload to the Worker/Pages. Used by the
// operator-side pack tool, not by the shipped app flow.
func Encrypt(cfg Config) ([]byte, error) {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key())
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

// Decrypt opens a blob fetched from either URL.
func Decrypt(blob []byte) (Config, error) {
	var cfg Config
	block, err := aes.NewCipher(key())
	if err != nil {
		return cfg, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return cfg, err
	}
	if len(blob) <= gcm.NonceSize() {
		return cfg, errors.New("config blob too short")
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
	if err != nil {
		return cfg, errors.New("config blob does not decrypt")
	}
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return cfg, fmt.Errorf("config payload invalid: %w", err)
	}
	if len(cfg.Exits) == 0 {
		return cfg, errors.New("config has no exits")
	}
	var pub ed25519.PublicKey
	if SigningPublicKeyHex != "" {
		rawPub, err := hex.DecodeString(SigningPublicKeyHex)
		if err != nil {
			return cfg, fmt.Errorf("invalid SigningPublicKeyHex: %w", err)
		}
		pub = ed25519.PublicKey(rawPub)
	}
	if err := cfg.Verify(pub, time.Now().UTC(), 0); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// LocalBlobPath is the encrypted blob next to the executable, the
// clean offline fallback for the Windows beta test: same encrypted
// format, no raw config, and it never touches stable behaviour
// because only the beta toggle path calls Fetch.
func LocalBlobPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "config.enc"
	}
	return filepath.Join(filepath.Dir(exe), "config.enc")
}

// Fetch tries the Worker first, then GitHub Pages, then jsDelivr, and falls back to a local
// encrypted config.enc beside the executable ONLY when offline / both remote
// sources fail. This guarantees users always receive server-side updates and
// exit rotations while preserving offline resilience.
//
// TODO(#32): Add Ed25519 signature verification with version/expiry/anti-rollback
// once the server-side signing public key is provisioned.
func Fetch(client *http.Client) (Config, string, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	var lastErr error
	for _, url := range []string{WorkerURL, PagesURL, JSDelivrURL} {
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		blob, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: status %d", url, resp.StatusCode)
			continue
		}
		cfg, err := Decrypt(blob)
		if err != nil {
			lastErr = err
			continue
		}
		return cfg, url, nil
	}
	if blob, err := os.ReadFile(LocalBlobPath()); err == nil {
		if cfg, err := Decrypt(blob); err == nil {
			return cfg, "local:config.enc", nil
		} else {
			lastErr = err
		}
	}
	return Config{}, "", fmt.Errorf("config fetch failed from worker, pages, jsdelivr and local fallback: %w", lastErr)
}
