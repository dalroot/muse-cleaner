# Internal proxy — from beta to stable v0.8.1 (historical note)

The internal proxy was developed and tested as the v0.8.0 beta series
(separate prereleases, up to v0.8.0-beta.6). It shipped in the stable
**v0.8.0** release and is part of the current stable **v0.8.1**:
https://github.com/dalroot/muse-cleaner/releases/tag/v0.8.1

This file is kept as a historical design note for that beta work. The
old instruction "do not merge to `main`" no longer applies — the code
is merged and released.

## What the beta added (now in stable)

- **Internal proxy switch** in the existing GUI. OFF = the user's own
  VPN/proxy. ON = isolated internal core.
- **Isolated core** (`pkg/internalproxy`): minimal Shadowsocks AEAD client
  (chacha20-ietf-poly1305 / aes-256-gcm / aes-128-gcm) behind a SOCKS5
  listener on `127.0.0.1` ephemeral port. No TUN, no system proxy change
  by the core, no routes/DNS/registry changes, no admin for the core,
  loopback-only, dies with the app, `Stop` closes listener + connections.
- **Encrypted config**: no raw config in the app. The app fetches an
  AES-256-GCM blob (Worker, then GitHub Pages fallback, then jsDelivr,
  then local), decrypts in memory only, probes the exits and picks the
  fastest healthy one. Real revocation is rotating blob/key/exits
  server-side (no app update).
- **Update button** (`pkg/updater`): compares with the latest GitHub
  release, downloads the GUI asset, verifies SHA-256 against the release
  `SHA256SUMS.txt`, swaps the exe (rename-aside, restore on failure) and
  restarts. Any failure changes nothing.

## Honest limits (still true in v0.8.1)

- The built-in exits may not connect on every network; if the internal
  proxy times out, use your own local proxy/VPN instead.
- Registering the patched copy still needs Windows Developer Mode once.
  Since v0.8.1 the app checks it **before** touching the existing Store
  install, so Muse is never removed when Developer Mode is off
  (issue #36).
