[🇷🇺 Русский](README.md) | [🇬🇧 English](README.en.md)

# Kalitka

#### Unified modular toolkit for improving internet quality on **Windows 10/11**

The goal of this project is to take a non-technical user by the hand and make improving their connection quality as
simple as possible.

---

## ⚡ Quick Start:

1. Open Windows PowerShell (Win + X → PowerShell (Terminal))
2. Paste and run:

```powershell
irm https://raw.githubusercontent.com/vitamin48/Kalitka/main/install.ps1 | iex
```

3. Choose Automatic mode, select the modules you need, and keep pressing: Continue, Continue, Continue...

P.S. Advanced users have access to fine-grained settings

---

## Available Modules

* **`[ ]` YouTube** — helps videos open and stream smoothly without buffering or stalling. Automatically tunes optimal
  connection parameters under the hood and verifies real download speed (`Zapret 2`).
* **`[ ]` Discord** *(temporarily disabled)* — helps stabilize chat, images, and voice connectivity. Runs together with
  the YouTube module inside a single process.
* **`[ ]` Telegram** — speeds up delivery of messages, channels, and media files over a local protected channel (
  `tg-ws-proxy-rs`, `127.0.0.1:1443`). *Note: voice and video calls do not pass through this mode — the WARP module is
  required for them (when both are enabled, calls are routed through WARP automatically).*
* **`[ ]` Cloudflare WARP** — an additional protected route for problematic websites and services that do not open
  reliably directly. Works without installing the official client (`usque` + `sing-box`), automatically selects the best
  endpoint, and saves backup options for quick switching. You can edit your custom list of websites in
  `domains_warp.txt` (your edits are preserved across updates).

**Nothing extra is installed:**

* If you select **Telegram only**, all other components are not downloaded or launched at all.
* If you select **WARP only**, `zapret-win-bundle` is not downloaded (unless direct registration against
  `api.cloudflareclient.com` is blocked).
* If you enable **WARP** together with **YouTube**, traffic routes are split automatically: regular Russian websites,
  banks, and your local network go directly, YouTube uses its optimizer, and problematic resources go through WARP.

## Technical Features

* **Manual WARP control (`Start / Stop / Restart`):** stop only WARP at any time (flushing the `FakeIP` cache) without
  affecting YouTube/Telegram, so you can turn on a third-party VPN without conflicts and bring WARP back afterward.
* **Startup WARP check** (notification only, with no unexpected automatic restarts).
* **DNS spoofing detector** with automatic encrypted **DoH** configuration (Windows 11).
* **Windows security checks:** monitors **Smart App Control** and automatically adds `%LOCALAPPDATA%\Kalitka` to Windows
  Defender exclusions before downloading `zapret-win-bundle` (logged and displayed in the console; automatically removed
  on complete uninstall).
* **Sanitized diagnostic report (`.zip`, up to 20 MB of raw logs):** available in Diagnostics and Settings — bundles
  logs and environment info with Windows username, computer name, external/LAN IPs, and secrets redacted.
* **Unified hidden autostart** (`KalitkaCombine` Task Scheduler entry with the proper startup order: `winws2` →
  `tg-ws-proxy` → `usque` → `sing-box`).
* **Shortcuts** (`Kalitka.lnk` on the Desktop and in the Start Menu, created automatically if missing; hybrid
  `launcher.ps1` saved as UTF-8 with BOM), **Diagnostics**, and **Complete Uninstall** of all processes inside the app
  directory, scheduled task, `WinDivert` driver, Defender exclusion, shortcuts, and files.

---

## Channel & Feedback

* News and updates: **[@kalitka_one](https://t.me/kalitka_one)**
* Send reports & questions: **[direct message the channel](https://t.me/kalitka_one?direct)**