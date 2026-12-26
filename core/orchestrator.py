from __future__ import annotations

import logging
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from config.settings import (
    APP_DIR,
    AUTOSTART_TASK_NAME,
    BG_RUNNER_PS1,
    GEO_BG_RUNNER_PS1,
    GEO_LAUNCH_VBS,
    GEO_OUTBOUNDS_FILE,
    GEO_TASK_NAME,
    LAUNCH_VBS,
    LOGS_DIR,
    PROJECT_ROOT,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CACHE_DB,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    TG_PROXY_EXE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.engine import Winws2Engine, build_winws2_args
from core.updater import BundlePaths, discover_bundle_paths
from modules.discord import build_discord_raw_args
from modules.router_singbox import write_singbox_config
from modules.telegram import build_tg_proxy_args, check_tg_proxy_alive, ensure_tg_proxy_running
from modules.warp import build_usque_args, get_free_warp_port
from modules.youtube import build_youtube_raw_args

logger = logging.getLogger(__name__)

OUR_BINARIES = ("winws2.exe", "tg-ws-proxy.exe", "usque.exe", "sing-box.exe")
ALL_APP_BINARIES = (*OUR_BINARIES, "deno.exe")
_WINDIVERT_USERS = {
    "winws.exe",
    "winws2.exe",
    "goodbyedpi.exe",
    "zapret.exe",
    "zapret2ui.exe",
    "byedpi.exe",
    "ciadpi.exe",
    "spoofdpi.exe",
}


@dataclass
class ServicesSnapshot:
    combine_status: dict[str, list[int]]
    service_states: dict[str, bool]
    stopped: list[str]
    autostart_installed: bool
    tun_up: bool


def _is_our_proc(proc: psutil.Process) -> bool:
    try:
        exe = proc.exe()
        if not exe:
            return False
        app_root = str(APP_DIR.resolve()).lower().rstrip("\\/")
        return str(Path(exe).resolve()).lower().startswith(app_root + "\\")
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def get_combine_status() -> dict[str, list[int]]:
    running: dict[str, list[int]] = {name: [] for name in OUR_BINARIES}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in running and _is_our_proc(proc):
                running[name].append(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return running


def is_any_combine_running() -> bool:
    st = get_combine_status()
    return any(pids for pids in st.values())


def get_active_tunnel(state: dict | None = None) -> str:
    """Return the active mutually-exclusive tunnel module: 'warp', 'geo', or ''."""
    st = state if state is not None else load_state()
    modules = list(st.get("enabled_modules") or [])
    saved = str(st.get("active_tunnel") or "")
    if saved == "geo" and "geo" in modules and GEO_OUTBOUNDS_FILE.exists():
        return "geo"
    if saved == "warp" and "warp" in modules and WARP_CONFIG_FILE.exists():
        return "warp"
    if "geo" in modules and GEO_OUTBOUNDS_FILE.exists() and "warp" not in modules:
        return "geo"
    if "warp" in modules and WARP_CONFIG_FILE.exists():
        return "warp"
    if "geo" in modules and GEO_OUTBOUNDS_FILE.exists():
        return "geo"
    return ""


def is_adapter_present(adapter_name: str = "kalitka-tun") -> bool:
    escaped = adapter_name.replace("'", "''")
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             f"if (Get-NetAdapter -Name '{escaped}' -ErrorAction SilentlyContinue) {{ 'YES' }} else {{ 'NO' }}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        return res.stdout.strip().upper() == "YES"
    except Exception:
        return False


def is_adapter_up(adapter_name: str = "kalitka-tun") -> bool:
    escaped = adapter_name.replace("'", "''")
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             f"(Get-NetAdapter -Name '{escaped}' -ErrorAction SilentlyContinue).Status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        return res.stdout.strip().lower() == "up"
    except Exception:
        return False


def _wait_adapter_gone(adapter_name: str = "kalitka-tun", timeout_sec: float = 8.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        if not is_adapter_present(adapter_name):
            return True
        time.sleep(0.35)
    return not is_adapter_present(adapter_name)


def _wait_adapter_up(adapter_name: str = "kalitka-tun", timeout_sec: float = 25.0) -> tuple[bool, float]:
    """Poll until the TUN adapter actually exists and reaches Status == 'Up'."""
    t0 = time.perf_counter()
    deadline = t0 + timeout_sec
    while time.perf_counter() < deadline:
        if is_adapter_up(adapter_name):
            return True, time.perf_counter() - t0
        time.sleep(0.4)
    return False, time.perf_counter() - t0


def _stop_targets(targets: tuple[str, ...]) -> list[str]:
    stopped: list[str] = []
    targets_low = {t.lower() for t in targets}
    if not targets_low:
        return stopped

    matched: list[tuple[psutil.Process, str, int]] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in targets_low and _is_our_proc(proc):
                matched.append((proc, name, proc.info["pid"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Respect requested order when terminating (e.g. sing-box before usque)
    order = {t.lower(): idx for idx, t in enumerate(targets)}
    matched.sort(key=lambda item: order.get(item[1], len(order)))

    for proc, name, pid in matched:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except psutil.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except psutil.TimeoutExpired:
                    pass
            stopped.append(f"Остановлен {name} (PID {pid})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return stopped


def _release_idle_windivert() -> None:
    """Stop WinDivert driver after stopping our winws2.exe if no other DPI bypass process is running."""
    time.sleep(0.25)
    for proc in psutil.process_iter(["name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in _WINDIVERT_USERS:
                return
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for drv in ("WinDivert", "WinDivert14"):
        try:
            q = subprocess.run(
                ["sc.exe", "query", drv],
                capture_output=True,
                text=True,
                encoding="cp866",
                errors="replace",
                timeout=5,
            )
            if q.returncode == 0 and "RUNNING" in q.stdout.upper():
                subprocess.run(["sc.exe", "stop", drv], capture_output=True, timeout=8)
                logger.info("Released idle %s driver after stopping winws2.exe", drv)
        except Exception as exc:
            logger.debug("Could not stop idle %s driver: %s", drv, exc)


def stop_app_processes(targets: tuple[str, ...] = ALL_APP_BINARIES, retries: int = 2) -> list[str]:
    """Safely terminate/kill only processes whose executable resides inside APP_DIR."""
    stopped: list[str] = []
    attempts = max(1, retries)
    for attempt in range(attempts):
        batch = _stop_targets(targets)
        stopped.extend(batch)
        if not batch or attempt == attempts - 1:
            break
        time.sleep(0.35)
    return stopped


def stop_all_combine_processes() -> list[str]:
    stopped = _stop_targets(("sing-box.exe", "usque.exe", "tg-ws-proxy.exe", "winws2.exe"))
    if any("sing-box.exe" in s for s in stopped):
        _wait_adapter_gone("kalitka-tun", timeout_sec=6.0)
    if any("winws2.exe" in s for s in stopped):
        _release_idle_windivert()
    return stopped


def _flush_dns_cache() -> None:
    try:
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)
    except Exception:
        pass


def get_services_snapshot(modules: list[str] | None = None, state: dict | None = None) -> ServicesSnapshot:
    """Collect process, service, TUN, and autostart statuses in a single batched pass."""
    st = state if state is not None else load_state()
    combine_status = get_combine_status()
    active_modules = list(modules or [])
    service_states: dict[str, bool] = {}

    if "youtube" in active_modules:
        service_states["youtube"] = bool(combine_status.get("winws2.exe"))

    if "telegram" in active_modules:
        tg_alive = bool(combine_status.get("tg-ws-proxy.exe"))
        if tg_alive:
            port = int(st.get("tg_port") or 1443)
            tg_alive = check_tg_proxy_alive(port)
        service_states["telegram"] = tg_alive

    u_alive = bool(combine_status.get("usque.exe"))
    sb_alive = bool(combine_status.get("sing-box.exe"))
    tun_up = is_adapter_up("kalitka-tun") if sb_alive else False
    active_tunnel = get_active_tunnel(st)

    if "warp" in active_modules:
        service_states["warp"] = u_alive and sb_alive and tun_up
    if "geo" in active_modules:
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


def is_youtube_running() -> bool:
    return bool(get_combine_status().get("winws2.exe"))


def is_telegram_proxy_running() -> bool:
    state = load_state()
    port = int(state.get("tg_port") or 1443)
    return bool(get_combine_status().get("tg-ws-proxy.exe")) and check_tg_proxy_alive(port)


def is_warp_running() -> tuple[bool, bool, bool]:
    """Return (usque_alive, singbox_alive, kalitka_tun_up)."""
    st = get_combine_status()
    return bool(st.get("usque.exe")), bool(st.get("sing-box.exe")), is_adapter_up("kalitka-tun")


def is_warp_fully_up() -> bool:
    u_alive, sb_alive, tun_up = is_warp_running()
    return u_alive and sb_alive and tun_up


def is_geo_running(state: dict | None = None) -> bool:
    st = state if state is not None else load_state()
    if not GEO_OUTBOUNDS_FILE.exists() or get_active_tunnel(st) != "geo":
        return False
    u_alive, sb_alive, tun_up = is_warp_running()
    return (not u_alive) and sb_alive and tun_up


def stop_youtube_only() -> list[str]:
    logger.info("Stopping YouTube (winws2.exe)...")
    stopped = _stop_targets(("winws2.exe",))
    if stopped:
        _release_idle_windivert()
    return stopped


def start_youtube_only(bundle: BundlePaths | None = None) -> tuple[bool, str]:
    if is_youtube_running():
        return True, "YouTube (winws2.exe) уже запущен."

    bundle = bundle or discover_bundle_paths()
    if bundle is None:
        return False, "Движок winws2.exe не найден. Переустановите YouTube или обновите компоненты."

    state = load_state()
    raw_args = build_combined_winws2_raw_args(state, ["youtube"])
    if not raw_args:
        return False, "Стратегия для YouTube ещё не подобрана. Выполните установку/переустановку YouTube."

    winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    try:
        subprocess.Popen(
            [str(bundle.winws2_exe)] + winws_args,
            cwd=str(bundle.winws2_exe.parent),
            creationflags=flags,
            close_fds=True,
        )
    except Exception as exc:
        logger.exception("Failed to start winws2.exe: %s", exc)
        return False, f"Не удалось запустить winws2.exe: {exc}"

    time.sleep(0.9)
    if is_youtube_running():
        return True, "YouTube (winws2.exe) успешно запущен."
    return False, "winws2.exe не удержался в памяти. Проверьте Smart App Control, Защитник Windows или конкурентов WinDivert."


def stop_telegram_only() -> list[str]:
    logger.info("Stopping Telegram proxy (tg-ws-proxy.exe)...")
    return _stop_targets(("tg-ws-proxy.exe",))


def start_telegram_only() -> tuple[bool, str]:
    if not TG_PROXY_EXE.exists():
        return False, "tg-ws-proxy.exe не найден. Переустановите Telegram или обновите компоненты."
    state = load_state()
    return ensure_tg_proxy_running(state)


def _stop_tunnel_processes(clear_fakeip_db: bool = True) -> list[str]:
    stopped = _stop_targets(("sing-box.exe", "usque.exe"))
    if _wait_adapter_gone("kalitka-tun", timeout_sec=8.0):
        logger.debug("kalitka-tun removed cleanly.")
    else:
        logger.warning("kalitka-tun still present after 8s wait.")
    if clear_fakeip_db and SINGBOX_CACHE_DB.exists():
        try:
            SINGBOX_CACHE_DB.unlink(missing_ok=True)
            stopped.append("Кэш FakeIP (singbox_cache.db) очищен.")
        except OSError as exc:
            logger.debug("Could not delete singbox_cache.db: %s", exc)
    _flush_dns_cache()
    stopped.append("Кэш DNS (включая FakeIP) очищен (ipconfig /flushdns).")
    return stopped


def stop_warp_only(clear_fakeip_db: bool = True) -> list[str]:
    """Stop sing-box.exe + usque.exe, wait for Wintun removal, and flush FakeIP DNS cache."""
    logger.info("Stopping WARP (sing-box + usque)...")
    return _stop_tunnel_processes(clear_fakeip_db=clear_fakeip_db)


def stop_geo_only(clear_fakeip_db: bool = True) -> tuple[bool, str]:
    """Stop standalone Subscription sing-box TUN cleanly."""
    logger.info("Stopping Subscription (sing-box)...")
    _stop_tunnel_processes(clear_fakeip_db=clear_fakeip_db)
    return True, "Подписка остановлена (теперь можно безопасно включать сторонний VPN или WARP)."


def _is_local_port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))
            return True
    except OSError:
        return False


def _wait_local_port_free(port: int, timeout_sec: float = 4.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        if _is_local_port_free(port):
            return True
        time.sleep(0.2)
    return _is_local_port_free(port)


def _wait_local_port(port: int, timeout_sec: float = 5.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return proc is None or proc.poll() is None
        except OSError:
            time.sleep(0.2)
    return False


def restart_singbox_only(
        enabled_modules: list[str] | None = None,
        tunnel_mode: str | None = None,
) -> tuple[bool, str]:
    """Restart ONLY sing-box.exe (keeps usque, winws2, tg-ws-proxy and singbox_cache.db intact)."""
    if not SINGBOX_EXE.exists():
        return False, "sing-box.exe не найден."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or []) if m != "discord"]
    mode = tunnel_mode if tunnel_mode in ("warp", "geo") else (get_active_tunnel(state) or "warp")

    cfg_path = write_singbox_config(state, modules, tunnel_mode=mode)
    _stop_targets(("sing-box.exe",))
    if is_adapter_present("kalitka-tun"):
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
    logger.info("Reloading sing-box only (mode=%s): %s", mode, sb_cmd)
    sb_proc = subprocess.Popen(sb_cmd, creationflags=flags, close_fds=True)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        logger.info("sing-box reloaded (%s); kalitka-tun Up in %.2fs", mode, elapsed)
        return True, f"sing-box перезапущен ({elapsed:.1f} с, FakeIP кэш сохранён)."
    if sb_proc.poll() is not None:
        return False, f"sing-box.exe завершился с кодом {sb_proc.returncode}. Проверьте singbox.log."
    return False, "sing-box запущен, но kalitka-tun не стал Up за 25 сек. Проверьте singbox.log."


def start_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start WARP (usque -> sing-box) in detached background; stops Subscription if running."""
    if not USQUE_EXE.exists():
        return False, "usque.exe не найден. Переустановите WARP или обновите компоненты."
    if not SINGBOX_EXE.exists():
        return False, "sing-box.exe не найден. Переустановите WARP или обновите компоненты."
    if not WARP_CONFIG_FILE.exists():
        return False, "Не найден warp_config.json. Сначала выполните настройку WARP."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["warp"]) if m != "discord"]
    if "warp" not in modules:
        modules.append("warp")

    if is_warp_fully_up() and get_active_tunnel(state) == "warp":
        return True, "WARP (usque + sing-box TUN) уже запущен и работает."

    _stop_targets(("sing-box.exe", "usque.exe"))
    if is_adapter_present("kalitka-tun"):
        logger.info("Waiting for stale kalitka-tun adapter to be released by Wintun...")
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)
    _flush_dns_cache()

    warp_port = int(state.get("warp_socks_port") or 1080)
    if not _wait_local_port_free(warp_port, timeout_sec=4.0):
        new_port = get_free_warp_port(max(1081, warp_port + 1))
        logger.warning(
            "WARP SOCKS5 port %d is still busy after stopping own processes; switching to free port %d",
            warp_port, new_port,
        )
        warp_port = new_port
        state["warp_socks_port"] = warp_port

    state["active_tunnel"] = "warp"
    state["enabled_modules"] = modules
    save_state(state)

    cfg_path = write_singbox_config(state, modules, tunnel_mode="warp")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)

    usque_cmd = [str(USQUE_EXE)] + build_usque_args(state, socks_port=warp_port)
    logger.info("Starting WARP usque: %s", usque_cmd)
    with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
        usque_proc = subprocess.Popen(usque_cmd, stdout=lf, stderr=subprocess.STDOUT, creationflags=flags,
                                      close_fds=True)

    if not _wait_local_port(warp_port, timeout_sec=5.0, proc=usque_proc):
        rc = usque_proc.poll()
        _stop_targets(("usque.exe",))
        if rc is not None:
            return False, f"usque.exe завершился сразу (код {rc}) на порту {warp_port}. Проверьте {USQUE_LOG_FILE}."
        return False, f"usque.exe не открыл локальный SOCKS5 порт {warp_port}. Проверьте {USQUE_LOG_FILE}."

    time.sleep(0.4)
    sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
    logger.info("Starting WARP sing-box: %s", sb_cmd)
    sb_proc = subprocess.Popen(sb_cmd, creationflags=flags, close_fds=True)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        if usque_proc.poll() is not None:
            return False, f"kalitka-tun поднялся, но usque.exe завершился (код {usque_proc.returncode}). Проверьте {USQUE_LOG_FILE}."
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        logger.info("kalitka-tun came Up in %.2fs (WARP mode, usque port %d)", elapsed, warp_port)
        return True, f"WARP (usque + sing-box kalitka-tun) успешно запущен ({elapsed:.1f} с, порт {warp_port})."

    if sb_proc.poll() is not None:
        return False, f"sing-box.exe завершился с кодом {sb_proc.returncode}. Проверьте лог singbox.log."
    return False, "sing-box запущен, но интерфейс kalitka-tun не появился/не стал Up за 25 сек. Проверьте лог singbox.log."


def restart_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    stop_warp_only(clear_fakeip_db=True)
    return start_warp_only(enabled_modules)


def start_geo_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start standalone Subscription (sing-box only, no usque); stops WARP if running."""
    if not SINGBOX_EXE.exists():
        return False, "sing-box.exe не найден. Переустановите Подписку или обновите компоненты."
    if not GEO_OUTBOUNDS_FILE.exists():
        return False, "Серверы Подписки ещё не отобраны. Выполните установку или «Переустановить»."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["geo"]) if m != "discord"]
    if "geo" not in modules:
        modules.append("geo")

    if is_geo_running(state):
        return True, "Подписка (sing-box kalitka-tun) уже запущена и работает."

    _stop_targets(("sing-box.exe", "usque.exe"))
    if is_adapter_present("kalitka-tun"):
        logger.info("Waiting for stale kalitka-tun adapter to be released by Wintun...")
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)
    _flush_dns_cache()

    state["active_tunnel"] = "geo"
    state["enabled_modules"] = modules
    save_state(state)

    cfg_path = write_singbox_config(state, modules, tunnel_mode="geo")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
    logger.info("Starting standalone Subscription sing-box: %s", sb_cmd)
    sb_proc = subprocess.Popen(sb_cmd, creationflags=flags, close_fds=True)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        logger.info("kalitka-tun came Up in %.2fs (Subscription mode)", elapsed)
        return True, f"Подписка (sing-box kalitka-tun) успешно запущена ({elapsed:.1f} с)."

    if sb_proc.poll() is not None:
        return False, f"sing-box.exe завершился с кодом {sb_proc.returncode}. Проверьте лог singbox.log."
    return False, "sing-box запущен, но интерфейс kalitka-tun не появился/не стал Up за 25 сек. Проверьте лог singbox.log."


def restart_geo_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Reload Subscription routes via sing-box (keeps FakeIP cache if already running in geo mode)."""
    if not GEO_OUTBOUNDS_FILE.exists():
        return False, "Серверы Подписки ещё не отобраны. Выполните установку или «Переустановить»."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["geo"]) if m != "discord"]
    if "geo" not in modules:
        modules.append("geo")

    if is_geo_running(state):
        ok, msg = restart_singbox_only(modules, tunnel_mode="geo")
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        if ok:
            return True, "Подписка перезапущена (маршруты обновлены, FakeIP кэш сохранён)."
        return False, msg

    return start_geo_only(modules)


def _is_task_installed(task_name: str) -> bool:
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", task_name],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=6,
        )
        return res.returncode == 0
    except Exception:
        return False


def is_autostart_installed() -> bool:
    return _is_task_installed(AUTOSTART_TASK_NAME)


def is_geo_updater_installed() -> bool:
    return _is_task_installed(GEO_TASK_NAME)


def remove_combine_autostart() -> str:
    if not is_autostart_installed():
        return "Задача автозапуска Kalitka не была установлена."
    res = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"],
        capture_output=True,
        text=True,
        encoding="cp866",
        errors="replace",
        timeout=8,
    )
    if res.returncode == 0:
        return f"Задача автозапуска '{AUTOSTART_TASK_NAME}' удалена."
    return f"Не удалось удалить задачу '{AUTOSTART_TASK_NAME}': {res.stdout.strip() or res.stderr.strip()}"


def remove_geo_updater_task() -> str:
    if not is_geo_updater_installed():
        return "Задача обновления подписки не была установлена."
    res = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", GEO_TASK_NAME, "/F"],
        capture_output=True,
        text=True,
        encoding="cp866",
        errors="replace",
        timeout=8,
    )
    if res.returncode == 0:
        return f"Задача '{GEO_TASK_NAME}' удалена."
    return f"Не удалось удалить задачу '{GEO_TASK_NAME}': {res.stdout.strip() or res.stderr.strip()}"


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def install_geo_updater_task() -> tuple[bool, str]:
    """Install hidden Task Scheduler entry running every 5 min (hourly refresh + emergency 0-alive reload)."""
    script_path = PROJECT_ROOT / "geo_refresh.py"
    py_exe = Path(sys.executable).resolve()
    geo_arg_str = subprocess.list2cmdline([str(script_path), "--tick"])

    ps_lines = [
        '$ErrorActionPreference = "SilentlyContinue"',
        f'$pyExe = {_ps_quote(str(py_exe))}',
        f'$workDir = {_ps_quote(str(PROJECT_ROOT))}',
        f'$geoArgStr = {_ps_quote(geo_arg_str)}',
        'Start-Process -FilePath $pyExe -WorkingDirectory $workDir -ArgumentList $geoArgStr -WindowStyle Hidden',
    ]
    GEO_BG_RUNNER_PS1.write_text("\r\n".join(ps_lines) + "\r\n", encoding="utf-8-sig")

    vbs_code = (
        'Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
        'ps1 = fso.GetParentFolderName(WScript.ScriptFullName) & "\\geo-runner.ps1"\r\n'
        'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False\r\n'
    )
    GEO_LAUNCH_VBS.write_text(vbs_code, encoding="ascii")

    ps_register = (
        "$ErrorActionPreference = 'Stop';"
        "$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        f"$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '//B \"{GEO_LAUNCH_VBS}\"';"
        "$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5);"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 12);"
        "$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest;"
        f"Register-ScheduledTask -TaskName '{GEO_TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_register],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=12,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip()
        logger.error("Failed to register %s: %s", GEO_TASK_NAME, err)
        return False, f"Ошибка регистрации задачи '{GEO_TASK_NAME}': {err}"
    return True, f"Задача автообновления подписки '{GEO_TASK_NAME}' установлена (проверка каждые 5 мин, обновление раз в час)."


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


def _write_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    """Generate UTF-8 BOM bg-runner.ps1 and ASCII launch-hidden.vbs with exact ordered startup."""
    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(state)
    lines: list[str] = [
        '$ErrorActionPreference = "SilentlyContinue"',
        f'$AppDir = {_ps_quote(str(APP_DIR))}',
        f'$LogsDir = {_ps_quote(str(LOGS_DIR))}',
        'if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }',
    ]

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
            winws_arg_str = subprocess.list2cmdline(winws_args)
            lines.extend([
                f'$winwsExe = {_ps_quote(str(bundle.winws2_exe))}',
                f'$winwsDir = {_ps_quote(str(bundle.winws2_exe.parent))}',
                f'$winwsArgStr = {_ps_quote(winws_arg_str)}',
                'Start-Process -FilePath $winwsExe -WorkingDirectory $winwsDir -ArgumentList $winwsArgStr -WindowStyle Hidden',
                'Start-Sleep -Milliseconds 900',
            ])

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_args = build_tg_proxy_args(state, with_log_file=True)
        tg_arg_str = subprocess.list2cmdline(tg_args)
        lines.extend([
            f'$tgExe = {_ps_quote(str(TG_PROXY_EXE))}',
            f'$tgArgStr = {_ps_quote(tg_arg_str)}',
            'Start-Process -FilePath $tgExe -ArgumentList $tgArgStr -WindowStyle Hidden',
        ])

    if tunnel == "warp" and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_args = build_usque_args(state)
        usque_arg_str = subprocess.list2cmdline(usque_args)
        usque_cmd_line = f'/s /c ""{USQUE_EXE}" {usque_arg_str} > "{USQUE_LOG_FILE}" 2>&1"'
        warp_port = int(state.get("warp_socks_port") or 1080)
        lines.extend([
            f'$usqueCmdLine = {_ps_quote(usque_cmd_line)}',
            'Start-Process -FilePath "cmd.exe" -ArgumentList $usqueCmdLine -WindowStyle Hidden',
            'for ($i = 0; $i -lt 20; $i++) {',
            f'  try {{ $c = New-Object Net.Sockets.TcpClient("127.0.0.1", {warp_port}); $c.Close(); break }} catch {{ Start-Sleep -Milliseconds 250 }}',
            '}',
            'Start-Sleep -Milliseconds 500',
        ])
        if SINGBOX_EXE.exists():
            write_singbox_config(state, active, tunnel_mode="warp")
            sb_arg_str = subprocess.list2cmdline(["run", "-c", str(SINGBOX_CONFIG_FILE)])
            lines.extend([
                f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
                f'$sbArgStr = {_ps_quote(sb_arg_str)}',
                'Start-Process -FilePath $sbExe -ArgumentList $sbArgStr -WindowStyle Hidden',
            ])
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        write_singbox_config(state, active, tunnel_mode="geo")
        sb_arg_str = subprocess.list2cmdline(["run", "-c", str(SINGBOX_CONFIG_FILE)])
        lines.extend([
            f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
            f'$sbArgStr = {_ps_quote(sb_arg_str)}',
            'Start-Process -FilePath $sbExe -ArgumentList $sbArgStr -WindowStyle Hidden',
        ])

    # UTF-8 with BOM is required so Windows PowerShell 5.1 (-File) parses Cyrillic paths cleanly
    BG_RUNNER_PS1.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8-sig")

    vbs_code = (
        'Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
        'ps1 = fso.GetParentFolderName(WScript.ScriptFullName) & "\\bg-runner.ps1"\r\n'
        'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False\r\n'
    )
    LAUNCH_VBS.write_text(vbs_code, encoding="ascii")


def update_autostart_scripts_if_installed(bundle: BundlePaths | None, enabled_modules: list[str]) -> bool:
    """Regenerate autostart scripts in place when Task Scheduler entry is already installed."""
    if not is_autostart_installed():
        return False
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo"):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)
    return True


def install_combine_autostart(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Create a single elevated Task Scheduler entry running ordered hidden startup after logon."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo"):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)

    ps_register = (
        "$ErrorActionPreference = 'Stop';"
        "$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        f"$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '//B \"{LAUNCH_VBS}\"';"
        "$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId;"
        "$trigger.Delay = 'PT6S';"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero);"
        "$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest;"
        f"Register-ScheduledTask -TaskName '{AUTOSTART_TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_register],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=12,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip()
        logger.error("Failed to register combine autostart task: %s", err)
        return False, f"Ошибка регистрации задачи автозапуска: {err}"

    if "geo" in active:
        install_geo_updater_task()
    elif is_geo_updater_installed():
        remove_geo_updater_task()

    stop_all_combine_processes()
    subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
    if tunnel in ("warp", "geo"):
        _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
    else:
        time.sleep(2.0)
    return True, f"Автозапуск '{AUTOSTART_TASK_NAME}' установлен (скрытый режим, правильный порядок запуска) и запущен!"


def start_combine_detached(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    """Start all active modules detached in background (only active_tunnel for WARP/Subscription)."""
    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(load_state())
    if "youtube" in active:
        start_youtube_only(bundle)
    if "telegram" in active:
        start_telegram_only()
    if tunnel == "warp":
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
    if tunnel in ("warp", "geo"):
        write_singbox_config(state, active, tunnel_mode=tunnel)

    if is_autostart_installed():
        _write_autostart_scripts(bundle, state, active)
        subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
        if tunnel in ("warp", "geo"):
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
    """Start all active modules attached to the current session (only active_tunnel for WARP/Subscription)."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    procs: list[subprocess.Popen] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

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
        procs.append(subprocess.Popen(tg_cmd, creationflags=creationflags))

    if tunnel == "warp" and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_cmd = [str(USQUE_EXE)] + build_usque_args(state)
        logger.info("Starting usque: %s", usque_cmd)
        with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
            usque_proc = subprocess.Popen(usque_cmd, stdout=lf, stderr=subprocess.STDOUT, creationflags=creationflags)
        procs.append(usque_proc)
        if _wait_local_port(int(state.get("warp_socks_port") or 1080), timeout_sec=5.0, proc=usque_proc):
            if SINGBOX_EXE.exists():
                cfg_path = write_singbox_config(state, active, tunnel_mode="warp")
                sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
                logger.info("Starting WARP sing-box: %s", sb_cmd)
                procs.append(subprocess.Popen(sb_cmd, creationflags=creationflags))
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        cfg_path = write_singbox_config(state, active, tunnel_mode="geo")
        sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
        logger.info("Starting Subscription sing-box: %s", sb_cmd)
        procs.append(subprocess.Popen(sb_cmd, creationflags=creationflags))

    return procs
