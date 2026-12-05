<img src="assets/logo-256.png" width="96" align="right" alt="GhostDPI logo">

# GhostDPI

GhostDPI opens websites blocked by your internet provider's DPI (Deep Packet Inspection) or DNS
filters. It is not a VPN: your traffic still goes straight to the destination server, so speed
and ping stay unchanged. It uses about 9–10 MB of memory and almost no CPU.

© 2026 Artapa (MIT License, see `LICENSE`). GhostDPI uses its own C engine on top of the
[WinDivert](https://github.com/basil00/WinDivert) packet driver (LGPL-3.0, see `licenses/`).

## Requirements
- Windows 10 or 11, 64-bit, with an administrator account.
- Kaspersky blocks the WinDivert packet driver; uninstall it before using GhostDPI.

## Quick start (what to click)

### Setup program (recommended)
1. Download `GhostDPI-Setup-<version>.exe` from the
   [latest release](https://github.com/artapa-labs/GhostDPI/releases/latest) and run it.
2. Optionally tick **Create a desktop shortcut**, then finish the wizard. GhostDPI goes to
   `C:\Program Files\GhostDPI`, with shortcuts in the Start menu and an entry in Windows'
   installed apps.
3. On the last page, leave **Open GhostDPI to measure and install the service** ticked: the
   panel measures your connection and installs the background service.

**Updates:** press **7** in the panel. When a newer version exists, GhostDPI downloads its setup,
checks the SHA-256, installs it and keeps your settings. From a command prompt:
`powershell -ExecutionPolicy Bypass -File "C:\Program Files\GhostDPI\app\panel.ps1" -Update`

To remove GhostDPI, use Windows' installed apps (or **8** in the panel).

### Zip (no setup program)
After extracting the zip, you only ever need these three launchers in the main folder:

| File | Purpose |
|---|---|
| `GhostDPI.cmd` | Opens the control panel to install, repair, diagnose, or configure GhostDPI. |
| `GhostDPI-Manual.cmd` | Runs GhostDPI in a standalone console window without installing a service (close the window to stop). |
| `GhostDPI-Tray.cmd` | Opens an optional status icon next to the Windows clock (Start/Stop, Manual, Panel, Diagnostics). |

### Option A — Background service (automatic with Windows)
1. Double-click `GhostDPI.cmd` and accept the administrator prompt.
2. Press **1** (**Install**).
3. When the final check reports access works cleanly, restart any app that was already open.

### Option B — Manual window (no install)
Double-click `GhostDPI-Manual.cmd` (or press **2** in the panel) and accept the administrator
prompt. GhostDPI stays active only while that console window is open; closing the window (or
pressing `Ctrl+C`) stops DPI bypass immediately and leaves no service behind.

## Language
The control panel, manual runner and system tray default to **English**, automatically switch to
**Turkish** when Windows is set to Turkish, and can be switched manually anytime under
**Advanced → Language** (or via `app\panel.ps1 -Lang en` / `-Lang tr`).

## Control panel

| Key | Item | What it does |
|---|---|---|
| 1 | Install / Repair | First lets you pick your encrypted DNS priority (Speed with live local CDN measurement, Speed + Privacy, Security, or Maximum Privacy, with an explicit AdGuard ad-blocking option). Then checks whether anything is blocked: if not, picks **Direct (DNS only)** and leaves your HTTPS and QUIC connections untouched; otherwise measures which preset works (including automatic TTL tuning if needed). Leaves alone a test site that opens without GhostDPI, ignores hosts-file pins (naming any dead pin), explains and offers to fix reachable access errors, and optionally checks Windows network settings (DoH bypass, TCP Auto-Tuning, RSS, Ethernet power saving). A preset you picked under Advanced is kept. |
| 2 | Manual Run | Opens a separate console window without installing; closing that window stops GhostDPI. |
| 3 | Diagnostics | Checks ping, packet loss, IPv6, DNS, Windows DoH bypass, HTTPS, blocked sites, clock, proxy, VPN, other DPI tools and GhostDPI; offers opt-in automatic fixes and copies an anonymized report to the clipboard. |
| 4 | Site Test | Tests whether a domain opens and diagnoses DNS blocks, DPI blocks, handshake timeouts, certificate interception, or IP blocks. |
| 5 | Stop / Start | Temporarily stops or starts the installed Windows service. |
| 6 | Advanced | DNS protection, DNS profile (live speed test, Google, Cloudflare, Cloudflare Security, Quad9, DNS.SB, AdGuard Ad-blocking, AdGuard Unfiltered, Standard), QUIC filter, preset selection (**Automatic** lets Install / Repair measure again), site exclude/include lists, language, system tray, shortcuts and service log. |
| 7 | Check Updates | Checks GitHub for a newer GhostDPI release and, on an installed copy, offers to download and install it with your settings kept. |
| 8 | Uninstall | Removes the Windows service, Program Files copy and shortcuts completely (through Windows' uninstaller when the setup program installed GhostDPI). |

All probes open a verified TLS handshake and close immediately without requesting a page or
launching any application.

## How it works
- **No block, no changes:** Install / Repair first measures with the **Direct (DNS only)**
  preset. If every test site opens that way, GhostDPI leaves HTTPS, HTTP and QUIC connections
  untouched and only answers DNS over HTTPS. Run Install / Repair again if sites get blocked later.
- **DPI blocks:** the engine splits the first packet of each TLS/HTTP connection after
  randomized decoy packets that the destination server discards, preventing inline filters from
  reading the target hostname. You can exclude specific domains (banking, anti-cheat) or limit
  DPI bypass to a selected domain list.
- **Long ClientHellos:** current browsers send a ClientHello larger than one packet, and Chrome
  and Brave often put the hostname in the second packet. With the split-SNI presets or a site
  list, the engine also reads that second packet: it cuts the hostname in two there and applies
  the site list to it. In those modes the engine also sees short packets to port 443 that do not
  start a TLS record and sends them on unchanged unless they carry the rest of a ClientHello;
  other traffic stays in the kernel.
- **Decoys stay short of the server:** when a preset gives decoys a short TTL, the engine reads
  the server's distance from the TTL of its SYN-ACK and makes the decoys expire a few routers
  before the server. A server one router away gets no decoy.
- **DNS blocks:** public lookups are answered over persistent HTTP/2 DNS-over-HTTPS by IP with a
  local TTL cache and in-flight query coalescing (`cloudflare` by default: 1.1.1.1 / 1.0.0.1;
  `google`; `cloudflare-sec`; `quad9`; `dnssb`; `adblock`: AdGuard Ad-blocking;
  `adguard-unfiltered`; or `standard`). Local/LAN names and Tailscale MagicDNS stay on the local
  resolver, oversized replies return RFC-compliant `TC=1` truncation, and unreachable DoH falls
  back cleanly.
- **QUIC:** only QUIC v1/v2 Initial packets (UDP 443, RFC 9000/9369 Long Header ≥ 1200 B) are
  dropped inside the kernel driver while TLS desync is active so browsers fall back to TCP without
  affecting other UDP 443 apps; disabled automatically in Direct mode.
- **Safety:** installs to `C:\Program Files\GhostDPI` (administrators only) and verifies SHA-256
  fingerprints before every install, service start and manual launch. Rolls back to the previous
  service if setup fails.
- **Reliability:** automatic service recovery on crash plus a capped 32 KB event/error log
  (`engine-error.log`).

## What GhostDPI changes on your PC
Before GhostDPI first starts (Install or the manual window), the panel lists these changes and
asks you to continue:
- **Install** adds the `GhostDPI` Windows service, which starts with Windows, and the WinDivert
  packet driver. The manual window uses the driver only while it stays open and installs nothing.
- If your internet provider blocks sites, the engine changes the first packets of web connections
  so the block cannot read them.
- With the QUIC filter on, it stops QUIC start packets so browsers use regular HTTPS.
- With DNS protection on, your DNS lookups (the names of the sites you open) go encrypted to the
  DNS provider you chose (Cloudflare by default) instead of your internet provider. Install asks
  whether to turn it on; **[6] Advanced** changes it later.
- **[8] Uninstall** removes the service, the files and the shortcuts.

## Privacy
GhostDPI collects nothing about you: no statistics, no tracking, no account. It connects to:
- your DNS provider, for DNS lookups while DNS protection is on;
- test targets during Install, Diagnostics and Site Test (a few well-known sites, `1.1.1.1`,
  `8.8.8.8` and any site you test), for a ping or a TLS handshake that closes at once;
- GitHub, only when you press **[7] Check Updates**.

## If Windows or your antivirus warns you
GhostDPI's files are not code-signed yet. Windows SmartScreen may say "Windows protected your PC",
an antivirus program can flag a new release by mistake, and on Windows 11 Smart App Control may
block the unsigned files.
- Download GhostDPI only from this repository's Releases page.
- Compare the SHA-256 of the file you downloaded with the `.sha256` file next to it on the
  Releases page, in PowerShell: `Get-FileHash .\GhostDPI-Setup-<version>.exe` (or the zip).
- Do not turn off Microsoft Defender or Smart App Control for GhostDPI, and do not add exclusions.
  Report a wrong detection at https://www.microsoft.com/wdsi/filesubmission and open an issue here.

## Folder layout

```
GhostDPI/
├── GhostDPI.cmd           # Control panel launcher
├── GhostDPI-Manual.cmd    # No-install manual window launcher
├── GhostDPI-Tray.cmd      # Optional system tray launcher
├── app/                   # Control panel, tray script, language dictionary and icon
├── bin/                   # Compiled engine and signed WinDivert packet driver
├── licenses/              # Third-party license (WinDivert LGPL-3.0)
├── assets/                # Logo source and setup program pictures (developers)
├── engine/                # C engine source code (developers)
├── scripts/               # Build and release packaging scripts (developers)
└── vendor/                # WinDivert SDK headers (developers)
```

## Building and packaging
Install Visual Studio C++ Build Tools (x64) and Inno Setup 7, then run:
- `scripts\build.ps1` — compiles `bin\ghostdpi-engine.exe` (`/W4 /sdl /guard:cf`), runs its
  64-check self-test and updates the SHA-256 fingerprints in `app\panel.ps1`.
- `scripts\package.ps1` — verifies all hashes and encoding, then creates a clean, shareable
  `dist\GhostDPI-<version>-win64.zip` archive, the `dist\GhostDPI-Setup-<version>.exe` setup
  program (`scripts\setup.iss`) and a `.sha256` file for each.
- `scripts\make-logo.ps1` — draws `app\ghostdpi.ico` and the pictures in `assets\` from the
  logo; run it only after changing the logo.
- `scripts\test-panel.ps1` — tests how Install / Repair picks a preset, with simulated
  measurements; it needs no administrator rights and starts no engine.
