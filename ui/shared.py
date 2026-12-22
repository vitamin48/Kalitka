from __future__ import annotations

import logging
import os
import subprocess

from rich.console import Console

from config.settings import RUNTIME_DOMAINS_WARP, save_state
from core.ui_widgets import checkbox_menu
from core.updater import load_geosite_catalog

logger = logging.getLogger(__name__)

console = Console()

CHANNEL_HANDLE = "@kalitka_one"
CHANNEL_URL = "https://t.me/kalitka_one"
CHANNEL_DIRECT_URL = "https://t.me/kalitka_one?direct"

MODULE_META = [
    ("youtube", "YouTube (Zapret 2 / winws2.exe)"),
    ("discord", "Discord (Zapret 2 / TCP + UDP STUN/Media)"),
    ("telegram", "Telegram (tg-ws-proxy-rs, 127.0.0.1:1443; с WARP звонки автоматически идут через WARP)"),
    ("warp", "Cloudflare WARP (usque MASQUE + единый TUN sing-box, russia_inside + domains_warp.txt)"),
]


def needs_winws2(modules: list[str]) -> bool:
    return "youtube" in modules or "discord" in modules or "warp" in modules


def open_url_safe(url: str) -> None:
    try:
        os.startfile(url)
    except Exception:
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "", url])
        except Exception as exc:
            logger.warning("Failed to open URL %s: %s", url, exc)


def select_modules_menu(current: list[str]) -> list[str]:
    return checkbox_menu(
        title="ВЫБОР МОДУЛЕЙ KALITKA",
        options=MODULE_META,
        default_selected=current or ["youtube"],
        console=console,
        subtitle="Стрелки ↑/↓ — выбор, Пробел — отметить, Enter — подтвердить.",
        require_one=True,
    )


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
        if cid == "discord" and "discord" in enabled_modules:
            label += " (уже в Zapret 2 — будет пропущен)"
        options.append((cid, label))

    return checkbox_menu(
        title="РАСШИРЕННЫЕ GEOSITE-СПИСКИ ДЛЯ WARP",
        options=options,
        default_selected=current,
        console=console,
        subtitle=f"Свой список доменов всегда читается из {RUNTIME_DOMAINS_WARP}",
        require_one=False,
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
