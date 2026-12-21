[🇷🇺 Русский](README.md) | [🇬🇧 English](README.en.md)

# 🚀 Zapret2YouTube Combine

Единый модульный комбайн улучшения качества интернета для **Windows 10/11**: выбирайте галочками только нужные модули, остальное
скрипт скачает, настроит, проверит и запустит сам.

---

## ⚡ Быстрый старт (одна команда)

Откройте **PowerShell** и выполните:

```powershell
irm https://raw.githubusercontent.com/vitamin48/Zapret2YouTube/main/install.ps1 | iex
```

---

## Доступные модули (чекбоксы цифрами + Enter)

* **`[ ]` 1. YouTube** — `Zapret 2` (`winws2.exe`) с глубоким тестом реальной скорости `googlevideo.com` (`yt-dlp` +
  `Deno`), поддержкой каталога, `blockcheck2` и Lua-оркестратора `circular`.
* **`[ ]` 2. Discord** — `Zapret 2` (`winws2.exe`, объединяется с YouTube в **одном** процессе через `--new` для TCP и
  UDP STUN/Media).
* **`[ ]` 3. Telegram** — `tg-ws-proxy-rs` (локальный MTProto → WebSocket на `127.0.0.1:1443`). *Важно: без WARP
  голосовые и видеозвонки в Telegram не работают.*
* **`[ ]` 4. Cloudflare WARP** — без официального клиента: `usque` (MASQUE HTTP/3 с **бесплатной регистрацией
  через `winws2.exe`** и автоподбором SNI) + **`sing-box` (единый TUN)** с поддержкой `config/domains_warp.txt` и
  выбираемых `geosite` `.srs`-списков.

**Умные зависимости:**

* Если выбран **только Telegram** — `zapret-win-bundle`, `Deno`, `usque` и `sing-box` вообще не скачиваются.
* Если выбран **WARP** вместе с **YouTube/Discord** — `sing-box` автоматически отправляет `.ru`, локальную сеть и
  YouTube/Discord напрямую (чтобы их обрабатывал `winws2.exe`), а выбранные домены и `geosite` — в `usque` SOCKS5.

## Удобства

* Автодетект **подмены DNS провайдером** и автонастройка шифрованного **DoH** (Windows 11).
* Проверка **Smart App Control** и добавление папки в исключения Защитника **до** скачивания `zapret-win-bundle`.
* **Единый скрытый автозапуск** (одна задача в Планировщике заданий с правильным порядком старта: `winws2` →
  `tg-ws-proxy` → `usque` → `sing-box`).
* Ярлыки на Рабочий стол и в меню «Пуск», **Диагностика** (`[3]`) и **Полное удаление** всех служб, драйвера
  `WinDivert`, исключений, ярлыков и файлов.