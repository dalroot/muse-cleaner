---
name: muse-cleaner
description: Use Muse Cleaner on Windows for leak-free Muse entry from sanctioned countries — install, AutoFix, Doctor diagnostics, rollback, and honest reporting of server admission. For AI agents helping a user run or troubleshoot Muse Cleaner v0.8.6.
---

# Muse Cleaner — Agent Skill

Muse Cleaner is a free, open-source (AGPL-3.0) Windows tool that gives Muse a
leak-free entry from sanctioned countries. One click: it finds a working
proxy/tunnel exit, firewall-fences Muse so it can talk only to that exit,
aligns timezone/locale with the exit country, applies verified gate patches,
launches Muse, and live-audits connections for 0 bypass. Everything is
atomic and reversible; any failure rolls back automatically and Muse is
never launched unfenced.

- Repository: https://github.com/dalroot/muse-cleaner
- Website: https://dalroot.github.io/muse-cleaner/
- Latest release: v0.8.6 (check https://github.com/dalroot/muse-cleaner/releases/latest)
- This skill (raw): https://raw.githubusercontent.com/dalroot/muse-cleaner/main/skills/muse-cleaner/SKILL.md

## Honesty rules — read first

- **Server admission is UNKNOWN and is Meta's decision.** A green result means
  the connection is clean and local gates are handled; it never proves the
  account was admitted. Never promise that any user will pass the sanctions
  gate, waitlist, or CCV/age check. Locked, waitlisted, or ccv-blocked
  accounts have no honest client-side bypass.
- **Clean Session is dangerous.** It can destroy a carrying session. Never
  recommend it as a routine fix; only with explicit user consent, a backup,
  and a clear warning.
- **The internal proxy does not connect direct from Iran on every network.**
  Its exits may time out; the fallback is the user's own local proxy or a
  TUN VPN. Never claim the built-in proxy works everywhere.
- Download only from official GitHub releases. Verify the SHA-256 against
  `SHA256SUMS.txt` before running; builds are not yet Authenticode-signed, so
  SmartScreen may warn (More info → Run anyway only after the hash matches).

## Install

1. Download `muse-cleaner-v0.8.6-gui.exe` (portable, recommended) or the CLI
   build from the latest release. No installer, no external runtime.
2. If Muse itself is missing or the Store is blocked, the release also
   carries the Muse 7.17 MSIX bundle and the Windows App Runtime 2 installer;
   install the runtime first, then Muse.
3. Registering the patched copy needs Windows **Developer Mode** once. Since
   v0.8.1 the app checks this before touching anything, so an existing Store
   Muse install is never removed when Developer Mode is off. Developer Mode
   can be turned back off after AutoFix finishes.

## Run

GUI: double-click the GUI build and click **AutoFix + Launch Muse**; approve
UAC when asked (elevation is requested only for firewall rules and timezone).

CLI (scripting, automation, diagnostics):

```powershell
muse-cleaner autofix          # One-click atomic repair + launch + verify
muse-cleaner doctor           # Inspect Muse package, proxy, and endpoints
muse-cleaner proxy force on   # Install & verify firewall fence (elevated)
muse-cleaner proxy verify     # Audit live Muse connections (confirm 0 bypass)
muse-cleaner patch --dry-run  # Check patch status without modifying files
muse-cleaner rollback         # Restore proxy, fence, environment & patches
muse-cleaner help             # Full command list
```

Exit paths, in order of preference:

1. **User's own local proxy** — v2rayN/Xray, sing-box, Clash, Hiddify,
   Nekoray, etc. exposing SOCKS5/HTTP on 127.0.0.1 with a non-sanctioned exit
   country. Muse Cleaner detects it automatically.
2. **TUN VPN** — Windscribe, Proton, Nord, WireGuard, etc. Per-process proxy
   isolation keeps the rest of the system untouched.
3. **Internal proxy** — turn on **Muse internal proxy** in the app, then
   AutoFix. Built-in exits may time out on some networks (see honesty rules).

The exit guard refuses to continue if the exit geolocates to a blocked
country. That refusal is correct behavior, not a bug to work around by
spoofing headers or IP — servers see the real connection IP.

## Verify and read the result

- The live audit must show **0 bypass** connections and 0 unexpected UDP.
- Gate audit in v0.8.6 covers 67 gates; `patch --dry-run` reports patch
  status without modifying files.
- Logs stay local at `%LOCALAPPDATA%\MuseCleaner\last-run.log`. Read the log
  before diagnosing; report the exact failure category, not a guess.
- Green = clean connection + local gates handled. Admission stays UNKNOWN
  until Muse itself loads the account (see honesty rules).

## Doctor and troubleshooting

Run `muse-cleaner doctor` first. It inspects the Muse package, WebView2
runtime, proxy, and required endpoints, and classifies refusals
(exit-ip / account / platform / client) with a concrete action line.

Common cases:

- **Internal proxy all exits failed** — the built-in exits timed out on this
  network. Switch to a local proxy or TUN VPN; do not retry endlessly.
- **WebView2 missing/broken** — Muse will not start. Install Microsoft Edge
  WebView2 Runtime x64, then re-run AutoFix.
- **Developer Mode off** — enable it once, run AutoFix, then it may be
  turned off again. The app will not remove the Store install.
- **Account waitlisted / ccv-blocked / iosOnlyRegistration** — server-side
  decisions. Client patches cannot change them. The honest paths are the
  official web sign-up bridge (complete activation on the web, then return
  to Windows) or waiting for admission. Never advise Clean Session or IP
  spoofing for these.
- **Settings did not return after closing** — run `muse-cleaner rollback`
  and verify system proxy, environment variables, and firewall rules are
  back to their prior state; if not, send a report (below) with the log.

## Rollback

`muse-cleaner rollback` (or the GUI Rollback button) restores the original
system proxy, environment variables, timezone/locale, firewall rules, and
patched files from local backups. Verify the user's internet works normally
after rollback; never leave a system fenced or proxied after the user asked
to undo.

## Anonymous report

The app can send an anonymous failure report (full in-app log plus
Muse/Windows versions; no IP, no personal data) to the project's report
service, mirrored to the Telegram bot @MuseCleanerReportsBot. Always show
the user the preview and get consent before sending. Reports are how failure
categories get fixed; a report with the exact log beats any description.

## Agent conduct

- State proof levels plainly: written, built, tested, live-verified are
  different things. Never claim a fix works before a live run proves it.
- Fetch logs yourself when you have access; do not make the user paste them.
- Never ask for or accept passwords or one-time codes.
- Do not touch Store registration, delete the app, or risk the user's
  install/session without a verified backup, a precise rollback, and the
  user's explicit go-ahead for that risk.
- Muse Cleaner is independent and not affiliated with or endorsed by Meta.
