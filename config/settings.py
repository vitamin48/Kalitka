from __future__ import annotations

import ctypes
import json
import logging
import os
import platform
import shutil
import sys
import tempfile
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from core.platform_utils import IS_LINUX, IS_WINDOWS, get_normalized_arch

APP_NAME = "Kalitka"
SERVICE_NAME = "Kalitka"
SERVICE_DISPLAY_NAME = "Kalitka DPI Bypass"
SERVICE_DESCRIPTION = "YouTube & Discord DPI bypass powered by bol-van/zapret2"
AUTOSTART_TASK_NAME = "KalitkaCombine"
GEO_TASK_NAME = "KalitkaGeoUpdater"

COMBO_TUNNEL_MODES: tuple[str, ...] = ("warp_geo", "geo_warp")
ALL_TUNNEL_MODES: tuple[str, ...] = ("warp", "geo", "warp_geo", "geo_warp")

BUNDLE_REPO = "bol-van/zapret-win-bundle"
BUNDLE_COMMIT_API = f"https://api.github.com/repos/{BUNDLE_REPO}/commits/master"
BUNDLE_ZIP_URL = f"https://github.com/{BUNDLE_REPO}/archive/refs/heads/master.zip"

ZAPRET2_API_URL = "https://api.github.com/repos/bol-van/zapret2/releases/latest"

DENO_API_URL = "https://api.github.com/repos/denoland/deno/releases/latest"
DENO_ZIP_URL = "https://github.com/denoland/deno/releases/latest/download/deno-x86_64-pc-windows-msvc.zip"

TG_PROXY_API_URL = "https://api.github.com/repos/valnesfjord/tg-ws-proxy-rs/releases/latest"
TG_PROXY_ZIP_URL = "https://github.com/valnesfjord/tg-ws-proxy-rs/releases/latest/download/tg-ws-proxy-x86_64-pc-windows-gnu.zip"

USQUE_API_URL = "https://api.github.com/repos/Diniboy1123/usque/releases/latest"
SINGBOX_API_URL = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"

ITDOG_GEOBLOCK_SRS_URL = "https://github.com/itdoginfo/allow-domains/releases/latest/download/geoblock.srs"
ITDOG_GOOGLE_AI_SRS_URL = "https://github.com/itdoginfo/allow-domains/releases/latest/download/google_ai.srs"
RU_GEOSITE_SRS_URL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs"
RU_GEOIP_SRS_URL = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCAL_CONFIG_DIR = PROJECT_ROOT / "config"

LOCAL_DOMAINS_YOUTUBE = LOCAL_CONFIG_DIR / "domains_youtube.txt"
LOCAL_DOMAINS_DISCORD = LOCAL_CONFIG_DIR / "domains_discord.txt"
LOCAL_DOMAINS_WARP = LOCAL_CONFIG_DIR / "domains_warp.txt"
LOCAL_DOMAINS_GEO = LOCAL_CONFIG_DIR / "domains_geo.txt"
LOCAL_GEOSITE_WARP = LOCAL_CONFIG_DIR / "geosite_warp.json"
LOCAL_STRATEGIES_FILE = LOCAL_CONFIG_DIR / "strategies.json"

if IS_WINDOWS:
    APP_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / APP_NAME
    _EXE_SUFFIX = ".exe"
else:
    APP_DIR = Path(os.environ.get("KALITKA_APP_DIR", "/opt/kalitka"))
    _EXE_SUFFIX = ""

BIN_DIR = APP_DIR / "bin"
NFQWS2_EXE = BIN_DIR / "nfqws2"
DENO_EXE = BIN_DIR / f"deno{_EXE_SUFFIX}"
TG_PROXY_EXE = BIN_DIR / f"tg-ws-proxy{_EXE_SUFFIX}"
USQUE_EXE = BIN_DIR / f"usque{_EXE_SUFFIX}"
SINGBOX_EXE = BIN_DIR / f"sing-box{_EXE_SUFFIX}"

BUNDLE_DIR = APP_DIR / ("bundle" if IS_WINDOWS else "zapret2")
RULESETS_DIR = APP_DIR / "rulesets"
LOGS_DIR = APP_DIR / "logs"

MAIN_LOG_FILE = LOGS_DIR / "kalitka.log"
WINWS2_DEBUG_LOG = LOGS_DIR / "winws2_debug.log"
BLOCKCHECK_LOG_FILE = LOGS_DIR / "blockcheck2.log"
TG_PROXY_LOG_FILE = LOGS_DIR / "tg_proxy.log"
USQUE_LOG_FILE = LOGS_DIR / "usque.log"
SINGBOX_LOG_FILE = LOGS_DIR / "singbox.log"
GEO_LOG_FILE = LOGS_DIR / "geo_updater.log"
WATCHDOG_LOG_FILE = LOGS_DIR / "watchdog.log"

STATE_FILE = APP_DIR / "state.json"
UPDATE_CACHE_FILE = APP_DIR / "update_cache.json"
WARP_CONFIG_FILE = APP_DIR / "warp_config.json"
SINGBOX_CONFIG_FILE = APP_DIR / "singbox_config.json"
SINGBOX_CACHE_DB = APP_DIR / "singbox_cache.db"
GEO_OUTBOUNDS_FILE = APP_DIR / "geo_outbounds.json"
GEO_LOCK_FILE = APP_DIR / "geo_refresh.lock"
WATCHDOG_PID_FILE = APP_DIR / "watchdog.pid"
TUNNEL_STATUS_FILE = APP_DIR / "tunnel_status.json"
BG_RUNNER_PS1 = APP_DIR / "bg-runner.ps1"
LAUNCH_VBS = APP_DIR / "launch-hidden.vbs"
GEO_BG_RUNNER_PS1 = APP_DIR / "geo-runner.ps1"
GEO_LAUNCH_VBS = APP_DIR / "geo-launch-hidden.vbs"
LINUX_BG_RUNNER_SH = APP_DIR / "bg-runner.sh"
LINUX_BG_STOP_SH = APP_DIR / "bg-stop.sh"

RUNTIME_DOMAINS_YOUTUBE = APP_DIR / "domains_youtube.txt"
RUNTIME_DOMAINS_DISCORD = APP_DIR / "domains_discord.txt"
RUNTIME_DOMAINS_WARP = APP_DIR / "domains_warp.txt"
RUNTIME_DOMAINS_GEO = APP_DIR / "domains_geo.txt"
RUNTIME_GEOSITE_WARP = APP_DIR / "geosite_warp.json"
RUNTIME_STRATEGIES_FILE = APP_DIR / "strategies.json"

DEFAULT_STATE: dict[str, Any] = {
    "bundle_commit": "",
    "deno_version": "",
    "tg_proxy_version": "",
    "usque_version": "",
    "singbox_version": "",
    "strategies_version": "",
    "remote_config_base_url": "",
    # Selected combine modules: youtube, discord, telegram, warp, geo (all unchecked by default)
    "enabled_modules": [],
    # Tunnel mode using kalitka-tun: "" | "warp" | "geo" | "warp_geo" | "geo_warp"
    "active_tunnel": "",
    # YouTube (Zapret2)
    "selected_strategy_id": "",
    "selected_strategy_name": "",
    "selected_mode": "",
    "custom_tcp_args": [],
    "custom_udp_args": [],
    "custom_raw_args": [],
    "last_speed_mbps": 0.0,
    "youtube_top_strategies": [],
    # Discord (Zapret2)
    "discord_strategy_id": "discord_default",
    "discord_strategy_name": "Discord TCP+UDP (Fake + Multisplit)",
    # Telegram (tg-ws-proxy-rs)
    "tg_port": 1443,
    "tg_secret": "",
    "tg_cf_domains": [],
    "tg_use_cf_priority": False,
    # Cloudflare WARP (usque + sing-box, standalone or combo with Subscription)
    "warp_socks_port": 1080,
    "warp_sni": "avito.ru",
    "warp_http2": False,
    "warp_port": 443,
    "warp_speed_mbps": 0.0,
    "warp_top_snis": [],
    "warp_geosites": ["russia_inside"],
    # Subscription (standalone sing-box or combo with WARP)
    # geo_mode: "full" (all traffic) | "smart" (RU+unblocked direct, RKN+geoblock VPN) | "geo_only" (only geoblock)
    # In combo modes ("warp_geo", "geo_warp") routing is always "smart" without mutating saved geo_mode.
    "geo_mode": "smart",
    "geo_last_checked_ai": True,
    "geo_sub_url": "",
    "geo_manual_links": [],
    "geo_last_updated": 0.0,
    "geo_last_ok_count": 0,
    "geo_last_total_count": 0,
    "geo_blacklist_countries": ["RU", "BY", "CN", "IR", "HK", "UA"],
    "geo_clash_api_port": 9090,
    "geo_clash_api_secret": "",
}


def ensure_app_dirs() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    RULESETS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)


def setup_logging() -> logging.Logger:
    """Configure deep rotating file logging for diagnostics."""
    ensure_app_dirs()

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    file_handler = RotatingFileHandler(
        MAIN_LOG_FILE,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s:%(funcName)s:%(lineno)d | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)

    logging.getLogger("httpcore").setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.INFO)

    logger = logging.getLogger(APP_NAME)
    logger.info("=" * 72)
    logger.info(
        "Session started | Python %s | OS: %s %s (%s) | Arch: %s",
        sys.version.split()[0], platform.system(), platform.release(), platform.version(), get_normalized_arch(),
    )
    logger.info("Executable: %s | CWD: %s | AppDir: %s", sys.executable, Path.cwd(), APP_DIR)
    logger.info("Admin/Root privileges: %s", is_admin())
    return logger


def shutdown_logging() -> None:
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        try:
            handler.flush()
            handler.close()
        except Exception:
            pass


def load_state() -> dict[str, Any]:
    ensure_app_dirs()
    state = dict(DEFAULT_STATE)
    if STATE_FILE.exists():
        try:
            raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                state.update(raw)
        except Exception as exc:
            logging.getLogger(__name__).exception("Failed to read state.json: %s", exc)
    return state


def save_state(state: dict[str, Any]) -> None:
    ensure_app_dirs()
    merged = dict(DEFAULT_STATE)
    merged.update(state)
    payload = json.dumps(merged, ensure_ascii=False, indent=2)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(APP_DIR),
                prefix="state_",
                suffix=".tmp",
                delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, STATE_FILE)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    summary = {
        "modules": merged.get("enabled_modules"),
        "tunnel": merged.get("active_tunnel"),
        "yt_id": merged.get("selected_strategy_id"),
        "yt_top": f"<{len(merged.get('youtube_top_strategies') or [])}>",
        "yt_args": (
            f"tcp={len(merged.get('custom_tcp_args') or [])},"
            f"udp={len(merged.get('custom_udp_args') or [])},"
            f"raw={len(merged.get('custom_raw_args') or [])}"
        ),
        "tg_port": merged.get("tg_port"),
        "tg_secret": "<REDACTED>" if merged.get("tg_secret") else "",
        "warp_sni": merged.get("warp_sni"),
        "warp_h2": merged.get("warp_http2"),
        "warp_top": f"<{len(merged.get('warp_top_snis') or [])}>",
        "geo_mode": merged.get("geo_mode"),
        "geo_nodes": f"{merged.get('geo_last_ok_count')}/{merged.get('geo_last_total_count')}",
        "geo_ai_chk": merged.get("geo_last_checked_ai"),
        "geo_url": "<REDACTED>" if merged.get("geo_sub_url") else "",
        "geo_manual": f"<REDACTED:{len(merged['geo_manual_links'])}>" if merged.get("geo_manual_links") else 0,
        "clash_secret": "<REDACTED>" if merged.get("geo_clash_api_secret") else "",
    }
    logging.getLogger(__name__).debug("Saved state.json: %s", summary)


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    if IS_LINUX:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    return False


def relaunch_as_admin() -> bool:
    if IS_WINDOWS:
        script = str(Path(sys.argv[0]).resolve())
        args = " ".join(f'"{a}"' for a in sys.argv[1:])
        params = f'"{script}" {args}'.strip()
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(PROJECT_ROOT), 1)
        return rc > 32

    if IS_LINUX and shutil.which("sudo"):
        script = str(Path(sys.argv[0]).resolve())
        try:
            os.execvp("sudo", ["sudo", sys.executable, script, *sys.argv[1:]])
        except OSError:
            return False
    return False
