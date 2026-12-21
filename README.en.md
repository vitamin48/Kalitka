[🇷🇺 Русский](README.md) | [🇬🇧 English](README.en.md)

# 🚀 Zapret2YouTube Combine

A unified modular internet quality improvement system for **Windows 10/11**: toggle only the modules you need with interactive checkboxes, and the launcher downloads, tunes, verifies, and orchestrates them automatically.

---

## ⚡ Quick Start (One-Line Command)

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/vitamin48/Zapret2YouTube/main/install.ps1 | iex
```

---

## Available Modules (Checkbox Selection)

* **`[ ]` 1. YouTube** — `Zapret 2` (`winws2.exe`) with deep `googlevideo.com` speed testing (`yt-dlp` + `Deno`), catalog benchmark, `blockcheck2`, and Lua `circular` orchestrator.
* **`[ ]` 2. Discord** — `Zapret 2` (`winws2.exe`, merged with YouTube inside a **single** `winws2.exe` process via `--new` for TCP + UDP STUN/Media).
* **`[ ]` 3. Telegram** — `tg-ws-proxy-rs` (local MTProto → WebSocket bridge at `127.0.0.1:1443`). *Note: voice/video calls require WARP/VPN.*
* **`[ ]` 4. Cloudflare WARP** — headless `usque` (MASQUE HTTP/3 with **free registration via `winws2.exe`** and SNI auto-tuning) + **`sing-box` (single TUN)** routing `config/domains_warp.txt` and selectable binary `.srs` `geosite` rule-sets.

**Smart Dependency Handling:**
* Selecting **Telegram only** skips downloading `zapret-win-bundle`, `Deno`, `usque`, and `sing-box`.
* Selecting **WARP** alongside **YouTube/Discord** automatically configures `sing-box` to route private IPs, `.ru` TLDs, and Zapret-managed YouTube/Discord directly (letting `winws2.exe` handle them), while routing selected blocked domains and `.srs` rule-sets through `usque`.

## Highlights
* **DNS Hijacking Detection** with automatic encrypted **DoH** configuration on Windows 11.
* **Windows Security Checks** (Smart App Control + Defender exclusion prompt prior to bundle download).
* **Ordered Hidden Autostart** via a single elevated Task Scheduler entry (`winws2` → `tg-ws-proxy` → `usque` → `sing-box`).
* Desktop & Start Menu shortcuts, live **Diagnostics** (`[3]`), and clean **Complete Uninstall** (processes, task, `WinDivert`, Defender exclusion, shortcuts, and all files).