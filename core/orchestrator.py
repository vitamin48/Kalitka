from __future__ import annotations

import logging
import subprocess
import sys
import time

from config.settings import (
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    LAUNCH_VBS,
    PROJECT_ROOT,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_EXE,
    TG_PROXY_EXE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
)
from core.autostart import (
    LINUX_GEO_SERVICE_UNIT,
    LINUX_GEO_TIMER_NAME,
    LINUX_GEO_TIMER_UNIT,
    LINUX_SERVICE_NAME,
    LINUX_SERVICE_UNIT,
    _write_autostart_scripts,
    _write_linux_autostart_scripts,
    install_combine_autostart,
    install_geo_updater_task,
    is_autostart_installed,
    is_geo_updater_installed,
    remove_combine_autostart,
    remove_geo_updater_task,
    update_autostart_scripts_if_installed,
)
from core.engine import Winws2Engine, build_winws2_args
from core.linux_firewall import apply_kalitka_nftables, remove_kalitka_nftables
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.proc_status import (
    ALL_APP_BINARIES,
    OUR_BINARIES,
    ServicesSnapshot,
    _DENO_BIN,
    _DPI_BIN,
    _SB_BIN,
    _TG_BIN,
    _USQUE_BIN,
    _WINDIVERT_USERS,
    _configure_linux_tun_dns,
    _flush_dns_cache,
    _is_local_port_free,
    _is_our_proc,
    _is_watchdog_proc,
    _release_idle_windivert,
    _stop_targets,
    _wait_adapter_gone,
    _wait_adapter_up,
    _wait_local_port,
    _wait_local_port_free,
    get_active_tunnel,
    get_combine_status,
    is_adapter_present,
    is_adapter_up,
    is_any_combine_running,
    is_combo_running,
    is_geo_running,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_warp_running,
    is_youtube_running,
    stop_app_processes,
)
from core.tunnel_lifecycle import (
    SINGBOX_LOG_MAX_BYTES,
    WATCHDOG_SCRIPT,
    _diagnose_singbox_exit,
    _format_post_start_warning,
    _probe_post_start_connectivity,
    _rotate_singbox_log_if_needed,
    _spawn_singbox_detached,
    _start_usque_and_singbox,
    _stop_tunnel_processes,
    _write_and_validate_singbox_config,
    is_watchdog_running,
    restart_combo_only,
    restart_geo_only,
    restart_singbox_only,
    restart_warp_only,
    start_combo_only,
    start_geo_only,
    start_warp_only,
    start_watchdog_detached,
    stop_combo_only,
    stop_geo_only,
    stop_warp_only,
    stop_watchdog_only,
)
from core.updater import BundlePaths, discover_bundle_paths
from modules.discord import build_discord_raw_args
from modules.router_singbox import write_singbox_config
from modules.telegram import build_tg_proxy_args, check_tg_proxy_alive, ensure_tg_proxy_running
from modules.warp import build_usque_args
from modules.youtube import build_youtube_raw_args

logger = logging.getLogger(__name__)

__all__ = [
    "OUR_BINARIES",
    "ALL_APP_BINARIES",
    "WATCHDOG_SCRIPT",
    "SINGBOX_LOG_MAX_BYTES",
    "LINUX_SERVICE_NAME",
    "LINUX_SERVICE_UNIT",
    "LINUX_GEO_SERVICE_UNIT",
    "LINUX_GEO_TIMER_NAME",
    "LINUX_GEO_TIMER_UNIT",
    "ServicesSnapshot",
    "is_watchdog_running",
    "stop_watchdog_only",
    "start_watchdog_detached",
    "get_combine_status",
    "is_any_combine_running",
    "get_active_tunnel",
    "is_adapter_present",
    "is_adapter_up",
    "stop_app_processes",
    "stop_all_combine_processes",
    "get_services_snapshot",
    "is_youtube_running",
    "is_telegram_proxy_running",
    "is_warp_running",
    "is_warp_fully_up",
    "is_combo_running",
    "is_geo_running",
    "stop_youtube_only",
    "start_youtube_only",
    "stop_telegram_only",
    "start_telegram_only",
    "stop_warp_only",
    "start_warp_only",
    "restart_warp_only",
    "stop_combo_only",
    "start_combo_only",
    "restart_combo_only",
    "stop_geo_only",
    "start_geo_only",
    "restart_geo_only",
    "restart_singbox_only",
    "is_autostart_installed",
    "is_geo_updater_installed",
    "remove_combine_autostart",
    "remove_geo_updater_task",
    "install_geo_updater_task",
    "build_combined_winws2_raw_args",
    "update_autostart_scripts_if_installed",
    "install_combine_autostart",
    "start_combine_detached",
    "restart_combine_in_background",
    "start_combine_foreground",
]


def stop_all_combine_processes() -> list[str]:
    stopped = stop_watchdog_only(clear_status=True)
    stopped.extend(_stop_targets((_SB_BIN, _USQUE_BIN, _TG_BIN, _DPI_BIN)))
    if any(_SB_BIN in s for s in stopped):
        _wait_adapter_gone("kalitka-tun", timeout_sec=6.0)
    if IS_LINUX:
        remove_kalitka_nftables()
    elif any(_DPI_BIN in s for s in stopped):
        _release_idle_windivert()
    return stopped


def get_services_snapshot(modules: list[str] | None = None, state: dict | None = None) -> ServicesSnapshot:
    """Collect process, service, TUN, and autostart statuses in a single batched pass."""
    st = state if state is not None else load_state()
    combine_status = get_combine_status()
    active_modules = list(modules or [])
    service_states: dict[str, bool] = {}

    if "youtube" in active_modules:
        service_states["youtube"] = bool(combine_status.get(_DPI_BIN))

    if "telegram" in active_modules:
        tg_alive = bool(combine_status.get(_TG_BIN))
        if tg_alive:
            port = int(st.get("tg_port") or 1443)
            tg_alive = check_tg_proxy_alive(port)
        service_states["telegram"] = tg_alive

    u_alive = bool(combine_status.get(_USQUE_BIN))
    sb_alive = bool(combine_status.get(_SB_BIN))
    tun_up = is_adapter_up("kalitka-tun") if sb_alive else False
    active_tunnel = get_active_tunnel(st)
    combo_up = u_alive and sb_alive and tun_up and GEO_OUTBOUNDS_FILE.exists() and (active_tunnel in COMBO_TUNNEL_MODES)

    if "warp" in active_modules:
        service_states["warp"] = (
            (u_alive and sb_alive and tun_up and active_tunnel in ("warp", *COMBO_TUNNEL_MODES))
        )
    if "geo" in active_modules:
        if active_tunnel in COMBO_TUNNEL_MODES:
            service_states["geo"] = combo_up
        else:
            service_states["geo"] = (
                    (not u_alive)
                    and sb_alive
                    and tun_up
                    and active_tunnel == "geo"
                    and GEO_OUTBOUNDS_FILE.exists()
            )

    stopped = [m for m, alive in service_states.items() if not alive]
    return ServicesSnapshot(
        combine_status=combine_status,
        service_states=service_states,
        stopped=stopped,
        autostart_installed=is_autostart_installed(),
        tun_up=tun_up,
    )


def stop_youtube_only() -> list[str]:
    logger.info("Stopping YouTube (%s)...", _DPI_BIN)
    stopped = _stop_targets((_DPI_BIN,))
    if IS_LINUX:
        ok, msg = remove_kalitka_nftables()
        if ok:
            stopped.append(msg)
    elif stopped:
        _release_idle_windivert()
    return stopped


def start_youtube_only(bundle: BundlePaths | None = None) -> tuple[bool, str]:
    if is_youtube_running():
        return True, f"YouTube ({_DPI_BIN}) уже запущен."

    bundle = bundle or discover_bundle_paths()
    if bundle is None:
        return False, f"Движок {_DPI_BIN} не найден. Переустановите YouTube или обновите компоненты."

    state = load_state()
    raw_args = build_combined_winws2_raw_args(state, ["youtube"])
    if not raw_args:
        return False, "Стратегия для YouTube ещё не подобрана. Выполните установку/переустановку YouTube."

    if IS_LINUX:
        nft_ok, nft_msg = apply_kalitka_nftables()
        if not nft_ok:
            return False, nft_msg

    winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
    try:
        if IS_LINUX:
            subprocess.Popen(
                [str(bundle.winws2_exe)] + winws_args,
                cwd=str(bundle.winws2_exe.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        else:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
            subprocess.Popen(
                [str(bundle.winws2_exe)] + winws_args,
                cwd=str(bundle.winws2_exe.parent),
                creationflags=flags,
                close_fds=True,
            )
    except Exception as exc:
        if IS_LINUX:
            remove_kalitka_nftables()
        logger.exception("Failed to start %s: %s", _DPI_BIN, exc)
        return False, f"Не удалось запустить {_DPI_BIN}: {exc}"

    time.sleep(0.9)
    if is_youtube_running():
        return True, f"YouTube ({_DPI_BIN}) успешно запущен."
    if IS_LINUX:
        remove_kalitka_nftables()
        return False, f"{_DPI_BIN} не удержался в памяти. Проверьте наличие nfnetlink_queue и права root."
    return False, "winws2.exe не удержался в памяти. Проверьте Smart App Control, Защитник Windows или конкурентов WinDivert."


def stop_telegram_only() -> list[str]:
    logger.info("Stopping Telegram proxy (%s)...", _TG_BIN)
    return _stop_targets((_TG_BIN,))


def start_telegram_only() -> tuple[bool, str]:
    if not TG_PROXY_EXE.exists():
        return False, f"{_TG_BIN} не найден. Переустановите Telegram или обновите компоненты."
    state = load_state()
    return ensure_tg_proxy_running(state)


def build_combined_winws2_raw_args(state: dict, enabled_modules: list[str]) -> list[str]:
    blocks: list[str] = []
    if "youtube" in enabled_modules:
        yt_block = build_youtube_raw_args(state, RUNTIME_DOMAINS_YOUTUBE)
        if yt_block:
            blocks.append(yt_block)
    # Discord temporarily disabled
    # if "discord" in enabled_modules:
    #     preferred_tcp = state.get("custom_tcp_args") or None
    #     dc_block = build_discord_raw_args(RUNTIME_DOMAINS_DISCORD, preferred_tcp_args=preferred_tcp)
    #     if dc_block:
    #         blocks.append(dc_block)

    combined: list[str] = []
    for idx, blk in enumerate(blocks):
        if idx > 0:
            combined.append("--new")
        combined.extend(blk)
    return combined


def start_combine_detached(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    """Start all active modules detached in background."""
    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(load_state())
    if "youtube" in active:
        start_youtube_only(bundle)
    if "telegram" in active:
        start_telegram_only()
    if tunnel in COMBO_TUNNEL_MODES:
        start_combo_only(tunnel, active)
    elif tunnel == "warp":
        start_warp_only(active)
    elif tunnel == "geo":
        start_geo_only(active)


def restart_combine_in_background(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Flush DNS, stop stale combine processes, and cleanly restart active modules in background."""
    active = [m for m in enabled_modules if m != "discord"]
    logger.info("Restarting combine in background for modules: %s", active)
    _flush_dns_cache()
    stop_all_combine_processes()

    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(state, active, tunnel_mode=tunnel)

    if is_autostart_installed():
        _write_autostart_scripts(bundle, state, active)
        if IS_LINUX:
            subprocess.run(["systemctl", "restart", LINUX_SERVICE_NAME], capture_output=True, timeout=45)
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
                _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
                _configure_linux_tun_dns("kalitka-tun")
        else:
            subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
                _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
            else:
                time.sleep(2.5)
    else:
        start_combine_detached(bundle, active)

    status = get_combine_status()
    started = [name for name, pids in status.items() if pids]
    if started:
        return True, f"Kalitka перезапущена ({', '.join(started)})."
    return False, "Не удалось запустить процессы Kalitka. Проверьте логи диагностики."


def start_combine_foreground(bundle: BundlePaths | None, enabled_modules: list[str]) -> list[subprocess.Popen]:
    """Start all active modules attached to the current session."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    procs: list[subprocess.Popen] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            eng = Winws2Engine(bundle)
            eng.start(RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args, enable_debug_log=True)
            if eng.process:
                procs.append(eng.process)
            time.sleep(0.8)

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_cmd = [str(TG_PROXY_EXE)] + build_tg_proxy_args(state, with_log_file=True)
        logger.info("Starting tg-ws-proxy: %s", tg_cmd)
        procs.append(subprocess.Popen(tg_cmd, creationflags=creationflags, start_new_session=IS_LINUX))

    if tunnel in ("warp", *COMBO_TUNNEL_MODES) and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_cmd = [str(USQUE_EXE)] + build_usque_args(state)
        logger.info("Starting usque (%s): %s", tunnel, usque_cmd)
        with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
            usque_proc = subprocess.Popen(
                usque_cmd,
                stdout=lf,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
                start_new_session=IS_LINUX,
            )
        procs.append(usque_proc)
        if _wait_local_port(int(state.get("warp_socks_port") or 1080), timeout_sec=5.0, proc=usque_proc):
            if SINGBOX_EXE.exists():
                v_ok, cfg_path, v_msg = _write_and_validate_singbox_config(state, active, tunnel)
                if not v_ok:
                    logger.error("Foreground sing-box (%s) config invalid: %s", tunnel, v_msg)
                    return procs
                _rotate_singbox_log_if_needed()
                sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
                logger.info("Starting sing-box (%s): %s", tunnel, sb_cmd)
                procs.append(subprocess.Popen(sb_cmd, creationflags=creationflags, start_new_session=IS_LINUX))
                if IS_LINUX:
                    up, _ = _wait_adapter_up("kalitka-tun", timeout_sec=15.0)
                    if up:
                        _configure_linux_tun_dns("kalitka-tun")
                if tunnel in COMBO_TUNNEL_MODES and WATCHDOG_SCRIPT.exists():
                    time.sleep(1.0)
                    wd_cmd = [sys.executable, str(WATCHDOG_SCRIPT)]
                    procs.append(
                        subprocess.Popen(
                            wd_cmd,
                            cwd=str(PROJECT_ROOT),
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            creationflags=creationflags,
                            start_new_session=IS_LINUX,
                        )
                    )
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        v_ok, cfg_path, v_msg = _write_and_validate_singbox_config(state, active, "geo")
        if not v_ok:
            logger.error("Foreground sing-box (geo) config invalid: %s", v_msg)
            return procs
        _rotate_singbox_log_if_needed()
        sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
        logger.info("Starting Subscription sing-box: %s", sb_cmd)
        procs.append(subprocess.Popen(sb_cmd, creationflags=creationflags, start_new_session=IS_LINUX))
        if IS_LINUX:
            up, _ = _wait_adapter_up("kalitka-tun", timeout_sec=15.0)
            if up:
                _configure_linux_tun_dns("kalitka-tun")

    return procs
