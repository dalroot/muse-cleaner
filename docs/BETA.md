# Muse Cleaner 0.8.0-beta.1 — internal proxy beta

Independent beta, separate from stable v0.7.0. Do not merge to `main`
without Jasmab's explicit order.

## What changed (additive only)

- **Internal proxy switch** in the existing GUI (same layout/theme as the
  approved preview). OFF = exact v0.7.0 behaviour (user's own VPN/proxy).
  ON = isolated internal core.
- **Isolated core** (`pkg/internalproxy`): minimal Shadowsocks AEAD client
  (chacha20-ietf-poly1305 / aes-256-gcm / aes-128-gcm) behind a SOCKS5
  listener on `127.0.0.1` ephemeral port. No TUN, no system proxy change
  by the core, no routes/DNS/registry changes, no admin for the core,
  loopback-only, dies with the app, `Stop` closes listener + connections.
  Chosen over embedded sing-box to keep the binary small
  (+~0.22 MB measured, see PR).
- **Encrypted config** (`pkg/betaconfig`): no raw config in the app. The
  app fetches an AES-256-GCM blob from the Worker
  (`muse-ai.roozaneh.workers.dev/beta-config`), falls back to GitHub Pages
  (`dalroot.github.io/muse-cleaner-site/beta/config.enc`), decrypts in
  memory only, probes both US exits and picks the fastest healthy one.
  Key is split/obfuscated in the binary — that raises extraction cost;
  real revocation is rotating blob/key/exits server-side (no app update).
- **Update button** (`pkg/updater`): compares with the latest GitHub
  release, downloads the GUI asset, verifies SHA-256 against the release
  `SHA256SUMS`, swaps the exe (rename-aside, restore on failure) and
  restarts. Any failure changes nothing.
- No Roozaneh purchase prompt (Jasmab: not now).

## Operator steps still required before public beta use

1. Pack the real exit config (never commit the plaintext):
   `go run ./cmd/beta-config-pack plain.json config.enc`
2. Upload `config.enc` to the Worker route above AND to the site repo at
   `beta/config.enc` (Pages fallback). Same blob in both places.
3. Live-test on a real Windows machine with the switch ON and OFF.

## Integration points for Sofia's share

- Core/config interfaces are `internalproxy.Exit`, `PickExit`, `Start`,
  and `betaconfig.Fetch`. Swap or extend behind those without touching
  the GUI.
- AutoFix only consumes the resulting `socks5://127.0.0.1:<port>` URL;
  fence/patcher code is untouched.
