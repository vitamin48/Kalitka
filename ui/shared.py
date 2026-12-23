from __future__ import annotations

import logging
import os
import subprocess

from rich.console import Console

from config.settings import RUNTIME_DOMAINS_WARP, save_state
from core.report_builder import is_telegram_running
from core.ui_widgets import checkbox_menu
from core.updater import load_geosite_catalog

logger = logging.getLogger(__name__)

console = Console()

CHANNEL_HANDLE = "@kalitka_one"
CHANNEL_URL = "https://t.me/kalitka_one"
CHANNEL_DIRECT_URL = "https://t.me/kalitka_one?direct"
CHANNEL_TG_URI = "tg://resolve?domain=kalitka_one"
CHANNEL_DIRECT_TG_URI = "tg://resolve?domain=kalitka_one&direct"

MODULE_META = [
    ("youtube", "YouTube (Zapret 2)"),
    # ("discord", "Discord (Zapret 2 / TCP + UDP STUN/Media)"),  # Временно отключён
    ("telegram", "Telegram (tg-ws-proxy-rs, 127.0.0.1:1443; с WARP звонки идут через WARP)"),
    ("warp", "Cloudflare WARP (usque MASQUE + единый TUN sing-box, russia_inside + domains_warp.txt)"),
    ("geo", "Геоблок / Своя подписка (VLESS и др. для AI Studio/OpenAI/Claude; работает в паре с WARP)"),
]

SERVICE_DISPLAY_NAMES = {
    "youtube": "YouTube",
    "telegram": "Telegram",
    "warp": "WARP",
    "geo": "Геоблок",
}


def get_active_modules(state: dict) -> list[str]:
    """Return enabled modules with temporarily disabled ones (e.g. discord) filtered out."""
    valid_ids = {mid for mid, _ in MODULE_META}
    return [m for m in (state.get("enabled_modules") or []) if m in valid_ids]


def needs_winws2(modules: list[str]) -> bool:
    # WARP fetches zapret-win-bundle lazily inside modules/warp.py only if direct registration fails
    return "youtube" in modules


def open_url_safe(url: str) -> None:
    try:
        os.startfile(url)
    except Exception:
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "", url])
        except Exception as exc:
            logger.warning("Failed to open URL %s: %s", url, exc)


def open_channel(direct: bool = False) -> None:
    """Open @kalitka_one channel (or its direct chat) directly inside Telegram app if running."""
    if is_telegram_running():
        url = CHANNEL_DIRECT_TG_URI if direct else CHANNEL_TG_URI
    else:
        url = CHANNEL_DIRECT_URL if direct else CHANNEL_URL
    open_url_safe(url)


def select_modules_menu(current: list[str]) -> list[str]:
    valid_ids = {mid for mid, _ in MODULE_META}
    clean_current = [m for m in current if m in valid_ids]
    chosen = checkbox_menu(
        title="Выберите нужные модули Kalitka:",
        options=MODULE_META,
        default_selected=clean_current,
        console=console,
        subtitle="Стрелки ↑/↓ — перемещение, Пробел — отметить, Enter — подтвердить.",
        require_one=True,
        box_title="МЕНЮ",
    )
    if "geo" in chosen and "warp" not in chosen:
        chosen.append("warp")
        console.print(
            "[cyan][i] Модуль «Геоблок / Своя подписка» пока работает в паре с WARP (единый sing-box TUN) — "
            "модуль WARP включён автоматически.[/cyan]"
        )
    return chosen


def select_warp_geosites_menu(current: list[str], enabled_modules: list[str]) -> list[str]:
    catalog = load_geosite_catalog()
    if not catalog:
        return current
    options: list[tuple[str, str]] = []
    for item in catalog:
        cid = item["id"]
        label = item["name"]
        if cid == "youtube" and "youtube" in enabled_modules:
            label += " (уже в Zapret 2 — будет пропущен)"
        options.append((cid, label))

    return checkbox_menu(
        title="Расширенные geosite-списки для WARP:",
        options=options,
        default_selected=current,
        console=console,
        subtitle=f"Свой список доменов всегда читается из {RUNTIME_DOMAINS_WARP}",
        require_one=False,
        box_title="НАСТРОЙКИ",
    )


def save_youtube_strategy_state(
        state: dict,
        strategy_id: str,
        strategy_name: str,
        tcp_args: list[str] | None = None,
        udp_args: list[str] | None = None,
        raw_args: list[str] | None = None,
        speed_mbps: float | None = None,
        mode: str | None = None,
) -> None:
    """Persist selected YouTube strategy parameters into state.json."""
    state["selected_strategy_id"] = strategy_id
    state["selected_strategy_name"] = strategy_name
    if mode is not None:
        state["selected_mode"] = mode
    state["custom_tcp_args"] = list(tcp_args or [])
    state["custom_udp_args"] = list(udp_args or [])
    state["custom_raw_args"] = list(raw_args or [])
    if speed_mbps is not None:
        state["last_speed_mbps"] = float(speed_mbps)
    save_state(state)
