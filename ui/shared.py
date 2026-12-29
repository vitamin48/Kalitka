from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from rich.console import Console

from config.settings import (
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    RUNTIME_DOMAINS_WARP,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_active_tunnel,
    is_combo_running,
    is_geo_running,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_youtube_running,
)
from core.platform_utils import open_url_in_user_session
from core.report_builder import is_telegram_running
from core.ui_widgets import checkbox_menu, select_menu
from core.updater import load_geosite_catalog
from tunnel_watchdog import read_tunnel_status

if TYPE_CHECKING:
    from core.orchestrator import ServicesSnapshot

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
    ("telegram", "Telegram (tg-ws-proxy-rs, 127.0.0.1:1443; звонки — через WARP или Подписку)"),
    ("warp", "Cloudflare WARP (Прокси, открывает сайты без геоблока)"),
    ("geo", "Подписка (своя конфигурация; отдельно или в связке с WARP)"),
]

ALL_SERVICE_IDS: tuple[str, ...] = ("youtube", "telegram", "warp", "geo")

SERVICE_DISPLAY_NAMES = {
    "youtube": "YouTube",
    "telegram": "Telegram",
    "warp": "WARP",
    "geo": "Подписка",
}

GEO_MODE_LABELS = {
    "full": "А. Весь трафик через VPN",
    "smart": "Б. Умная маршрутизация (Сайты РФ напрямую, что работает медленно и геоблок через VPN)",
    "geo_only": "В. Только геоблок (остальное напрямую. Полезно, если подписка общедоступна)",
}

GEO_MODE_SHORT = {
    "full": "А: Весь трафик",
    "smart": "Б: Умная маршрутизация",
    "geo_only": "В: Только геоблок",
}

TUNNEL_MODE_LABELS = {
    "warp": "Только WARP",
    "geo": "Только Подписка (выбор режимов А / Б / В)",
    "warp_geo": "Связка: WARP → Подписка (AI через Подписку, всегда режим Б)",
    "geo_warp": "Связка: Подписка → WARP (AI через Подписку, всегда режим Б)",
}

TUNNEL_MODE_SHORT = {
    "warp": "Только WARP",
    "geo": "Только Подписка",
    "warp_geo": "WARP → Подписка",
    "geo_warp": "Подписка → WARP",
}


def geo_mode_needs_ai_check(geo_mode: str) -> bool:
    """Modes B (smart) and C (geo_only) require AI Studio / Gemini captcha verification."""
    return geo_mode in ("smart", "geo_only")


def get_active_modules(state: dict) -> list[str]:
    """Return enabled modules with temporarily disabled ones (e.g. discord) filtered out."""
    valid_ids = {mid for mid, _ in MODULE_META}
    return [m for m in (state.get("enabled_modules") or []) if m in valid_ids]


def is_module_installed(module_id: str, state: dict | None = None) -> bool:
    """Return True if the module is enabled and has its required configuration on disk."""
    st = state if state is not None else load_state()
    if module_id not in get_active_modules(st):
        return False
    if module_id == "youtube":
        return bool(st.get("selected_strategy_name"))
    if module_id == "telegram":
        return bool(st.get("tg_secret"))
    if module_id == "warp":
        return WARP_CONFIG_FILE.exists()
    if module_id == "geo":
        return GEO_OUTBOUNDS_FILE.exists()
    return False


def is_combo_available(state: dict | None = None) -> tuple[bool, list[str]]:
    """Check whether both WARP and Subscription are installed and ready for combo mode."""
    st = state if state is not None else load_state()
    missing: list[str] = []
    if not is_module_installed("warp", st):
        missing.append("WARP")
    if not is_module_installed("geo", st):
        missing.append("Подписка")
    return (len(missing) == 0), missing


def format_combo_status_summary(state: dict | None = None, snap: ServicesSnapshot | None = None) -> str:
    """Return human-readable live status of the WARP+Subscription failover combo."""
    st = state if state is not None else load_state()
    mode = get_active_tunnel(st)
    if mode not in COMBO_TUNNEL_MODES:
        return TUNNEL_MODE_SHORT.get(mode, "выкл")

    running = is_combo_running(st) if snap is None else (
            bool(snap.service_states.get("warp")) and bool(snap.service_states.get("geo"))
    )
    if not running:
        return f"остановлена ({TUNNEL_MODE_SHORT.get(mode, mode)})"

    ts = read_tunnel_status()
    t_out = str(ts.get("tunnel_out") or ("warp-out" if mode == "warp_geo" else "geo-out"))
    a_out = str(ts.get("ai_out") or "geo-out")
    w_alive = ts.get("warp_alive")
    g_alive = ts.get("geo_alive")

    if mode == "warp_geo":
        if t_out == "geo-out":
            main_txt = "[yellow]РЕЗЕРВ: Подписка[/yellow] (WARP недоступен)"
        else:
            main_txt = "[green]WARP активен[/green]"
    else:
        if t_out == "warp-out":
            main_txt = "[yellow]РЕЗЕРВ: WARP[/yellow] (Подписка недоступна)"
        else:
            main_txt = "[green]Подписка активна[/green]"

    ai_txt = "Подписка" if a_out == "geo-out" else "[yellow]WARP (резерв)[/yellow]"
    if w_alive is False and g_alive is False:
        main_txt = "[red]ОБА КАНАЛА НЕДОСТУПНЫ[/red]"
    return f"{main_txt} | AI: {ai_txt}"


def is_any_module_configured(state: dict | None = None, autostart_installed: bool = False) -> bool:
    """Return True if Kalitka has completed initial setup for at least one module."""
    st = state if state is not None else load_state()
    modules = get_active_modules(st)
    return bool(modules) and (
            bool(st.get("selected_strategy_name"))
            or bool(st.get("tg_secret"))
            or WARP_CONFIG_FILE.exists()
            or GEO_OUTBOUNDS_FILE.exists()
            or bool(st.get("geo_sub_url"))
            or bool(st.get("geo_manual_links"))
            or autostart_installed
    )


def get_service_status(
        module_id: str,
        state: dict | None = None,
        snap: ServicesSnapshot | None = None,
) -> str:
    """Return one of: 'running', 'stopped', 'not_installed'."""
    st = state if state is not None else load_state()
    if not is_module_installed(module_id, st):
        return "not_installed"

    if snap is not None and module_id in snap.service_states:
        return "running" if snap.service_states[module_id] else "stopped"

    if module_id == "youtube":
        return "running" if is_youtube_running() else "stopped"
    if module_id == "telegram":
        return "running" if is_telegram_proxy_running() else "stopped"
    if module_id == "warp":
        return "running" if (
                    is_warp_fully_up() and get_active_tunnel(st) in ("warp", *COMBO_TUNNEL_MODES)) else "stopped"
    if module_id == "geo":
        return "running" if is_geo_running(st) else "stopped"
    return "stopped"


def format_service_status_markup(status: str) -> str:
    """Return Rich-formatted status string for subtitles/panels."""
    if status == "running":
        return "[green]РАБОТАЕТ[/green]"
    if status == "stopped":
        return "[red]ОСТАНОВЛЕН[/red]"
    return "[dim]НЕ УСТАНОВЛЕН[/dim]"


def format_service_status_plain(status: str) -> str:
    """Return plain-text bracketed status tag for menu option labels."""
    if status == "running":
        return "[РАБОТАЕТ]"
    if status == "stopped":
        return "[ОСТАНОВЛЕН]"
    return "[НЕ УСТАНОВЛЕН]"


def needs_winws2(modules: list[str]) -> bool:
    # WARP fetches zapret2 lazily inside modules/warp.py only if direct registration fails
    return "youtube" in modules


def open_url_safe(url: str) -> None:
    if not open_url_in_user_session(url):
        console.print(f"[dim]Откройте ссылку вручную: {url}[/dim]")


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
        subtitle=(
            "Стрелки ↑/↓ — перемещение, Пробел — отметить, Enter — подтвердить.\n"
            "Если выбрать и WARP, и Подписку — можно включить связку с автопереключением (режим Б)."
        ),
        require_one=True,
        box_title="МЕНЮ",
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
        title="Расширенные списки заблокированных сайтов:",
        options=options,
        default_selected=current,
        console=console,
        subtitle=f"Свой список доменов всегда читается из {RUNTIME_DOMAINS_WARP}",
        require_one=False,
        box_title="НАСТРОЙКИ",
    )


def serialize_youtube_strategy_entry(
        strategy_id: str,
        strategy_name: str,
        tcp_args: list[str] | None = None,
        udp_args: list[str] | None = None,
        raw_args: list[str] | None = None,
        speed_mbps: float = 0.0,
) -> dict:
    return {
        "id": strategy_id,
        "name": strategy_name,
        "tcp_args": list(tcp_args or []),
        "udp_args": list(udp_args or []),
        "raw_args": list(raw_args or []),
        "speed_mbps": round(float(speed_mbps), 2),
    }


def save_youtube_strategy_state(
        state: dict,
        strategy_id: str,
        strategy_name: str,
        tcp_args: list[str] | None = None,
        udp_args: list[str] | None = None,
        raw_args: list[str] | None = None,
        speed_mbps: float | None = None,
        mode: str | None = None,
        top_strategies: list[dict] | None = None,
) -> None:
    """Persist selected YouTube strategy parameters (and optional top-3 list) into state.json."""
    state["selected_strategy_id"] = strategy_id
    state["selected_strategy_name"] = strategy_name
    if mode is not None:
        state["selected_mode"] = mode
    state["custom_tcp_args"] = list(tcp_args or [])
    state["custom_udp_args"] = list(udp_args or [])
    state["custom_raw_args"] = list(raw_args or [])
    if speed_mbps is not None:
        state["last_speed_mbps"] = float(speed_mbps)
    if top_strategies is not None:
        state["youtube_top_strategies"] = list(top_strategies)
    save_state(state)


def switch_youtube_strategy_from_top() -> tuple[bool, str]:
    """Allow quick switching between saved top-3 YouTube strategies without re-benchmarking."""
    state = load_state()
    top3 = list(state.get("youtube_top_strategies") or [])
    if not top3:
        return False, "Сохранённый список топ-3 стратегий YouTube пуст. Запустите подбор стратегий."

    cur_id = str(state.get("selected_strategy_id") or "")
    options: list[tuple[str, str]] = []
    for idx, entry in enumerate(top3):
        sid = str(entry.get("id") or "")
        sname = str(entry.get("name") or sid)
        spd = float(entry.get("speed_mbps") or 0.0)
        mark = "  ← текущая" if sid == cur_id else ""
        options.append((str(idx), f"{sname} ({spd:.2f} Мбит/с){mark}"))
    options.append(("back", "Назад"))

    picked = select_menu(
        title="БЫСТРОЕ ПЕРЕКЛЮЧЕНИЕ СТРАТЕГИИ YOUTUBE (ТОП-3)",
        options=options,
        default_index=0,
        console=console,
        allow_esc=True,
        esc_value="back",
    )
    if picked == "back":
        return False, "Отменено."

    chosen = top3[int(picked)]
    save_youtube_strategy_state(
        state,
        strategy_id=str(chosen.get("id") or "catalog"),
        strategy_name=str(chosen.get("name") or "catalog"),
        tcp_args=chosen.get("tcp_args") or [],
        udp_args=chosen.get("udp_args") or [],
        raw_args=chosen.get("raw_args") or [],
        speed_mbps=float(chosen.get("speed_mbps") or 0.0),
        mode="catalog",
    )
    return True, f"Выбрана стратегия YouTube: {chosen.get('name')}."
