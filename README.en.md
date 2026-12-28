[🇷🇺 Русский](README.md) | [🇬🇧 English](README.en.md)

# Kalitka

#### Unified modular toolkit for improving internet quality on **Windows 10/11** and **Linux (Ubuntu)**

The goal of this project is to take a non-technical user by the hand and make improving their connection quality as
simple as possible.

---

## ⚡ Quick Start

### Windows 10 / 11

1. Open Windows PowerShell (`Win + X` → PowerShell / Terminal)
2. Paste and run:

```powershell
irm https://raw.githubusercontent.com/vitamin48/Kalitka/main/install.ps1 | iex
```

### Linux (Ubuntu 22.04 / 24.04 Desktop & Debian-based distros)

1. Open Terminal (`Ctrl + Alt + T`)
2. Paste and run:

```bash
curl -fsSL https://raw.githubusercontent.com/vitamin48/Kalitka/main/install.sh | sudo bash
```

*If `curl` is not installed yet (for example, on a fresh Ubuntu Desktop):*

```bash
sudo apt install -y curl && curl -fsSL https://raw.githubusercontent.com/vitamin48/Kalitka/main/install.sh | sudo bash
```

Once installed, Kalitka can be launched from any terminal using the **`kalitka`** command (or from the desktop
application menu).

---

## Available Modules

* **`[ ]` YouTube** — helps videos open and stream smoothly without buffering or stalling. Automatically tunes
  connection parameters under the hood and verifies real download speed (`Zapret 2`: `winws2` on Windows /
  `nfqws2 + nftables` on Linux).
* **`[ ]` Discord** *(temporarily disabled)* — stabilizes chat, media, and voice connectivity.
* **`[ ]` Telegram** — speeds up delivery of messages, channels, and media files over a local protected channel (
  `tg-ws-proxy-rs`, `127.0.0.1:1443`). *Important: voice and video calls do not pass through this mode — WARP or
  Subscription (mode A/B) is required for calls.*
* **`[ ]` Cloudflare WARP** — free protected route without needing a personal subscription (`usque` + `sing-box` TUN)
  for slow websites and Telegram calls. Automatically picks the best SNI and saves backup options.
* **`[ ]` Subscription (add your own config)** — connect your own subscription URL or proxy links (`vless://`,
  `trojan://`, `ss://`, `vmess://`, `hy2://`, `tuic://`). **Does not require WARP** (works separately from it) and
  supports 3 modes:
    * **A. Full VPN** — routes all computer traffic *(except LAN)* through the subscription; fast server selection (
      ping).
    * **B. Smart Routing** — routes Russian websites and regular foreign traffic directly, while sending slow websites,
      Telegram, geoblocked services *(and YouTube if the YouTube module is off)* through the subscription.
    * **C. Geoblock Only** — routes only geoblocked services (AI Studio, Gemini, ChatGPT, Claude, etc. + your custom
      list) through the subscription, with mandatory geoblock and captcha node verification. Ideal for free or metered
      subscriptions.

**Nothing extra is installed:**

* If you select **Telegram only**, all other components are not downloaded or launched at all.
* **WARP** and **Subscription** are mutually exclusive: enabling one cleanly stops the other while keeping all saved
  settings and lists intact.
* Custom edits in domain lists (`domains_youtube.txt`, `domains_warp.txt`, `domains_geo.txt`) are preserved across
  updates.

## Technical Features

* **Simple per-service management:** each module in *Services* has its own card (`Start` / `Stop` / `Restart` /
  `Reinstall`), and the Subscription mode (`A / B / C`) can be switched both in its card and in *Settings*.
* **Smart VPN conflict detection:** disconnected tray clients, split-tunnel local OpenVPN/WireGuard, and virtual LANs
  such as Radmin VPN do not block startup; warnings only appear when a foreign adapter actually captures default
  internet routing.
* **DNS spoofing detector:** automatic encrypted DNS configuration (`DoH` on Windows 11, `DoT` in `systemd-resolved` on
  Linux) and automatic DNS routing through `kalitka-tun` (`resolvectl` on Ubuntu).
* **Environment checks:** monitors Smart App Control and manages `%LOCALAPPDATA%\Kalitka` Defender exclusions on
  Windows; checks `/dev/net/tun`, `nftables`, and `nfnetlink_queue` on Linux.
* **Sanitized diagnostic report (`.zip`, up to 20 MB of raw logs):** available in *Diagnostics, logs* (all logs or last
  `1/2/6/24` hours) with username, computer name, LAN/external IPs, links, and keys redacted.
* **Autostart & Subscription auto-refresh:** unified hidden autostart (Windows Task Scheduler / Linux `systemd`
  `kalitka.service`) and hourly background Subscription node refresh.
* **Complete Uninstall:** cleanly removes processes, autostart, `WinDivert` (Windows) / isolated `nftables` table and
  `systemd` units (Linux), shortcuts, and all files.

---

## Channel & Feedback

* News and updates: **[@kalitka_one](https://t.me/kalitka_one)**. Subscribing is the best thank-you.
* To send logs if something doesn't work or ask questions, message the channel directly:
  *[direct message the channel](https://t.me/kalitka_one?direct)*