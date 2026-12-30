from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psutil

from config.settings import (
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    PROJECT_ROOT,
    SINGBOX_CACHE_DB,
    SINGBOX_EXE,
    SINGBOX_LOG_FILE,
    TUNNEL_STATUS_FILE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    WATCHDOG_PID_FILE,
    load_state,
    save_state,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.proc_status import (
    _SB_BIN,
    _USQUE_BIN,
    _configure_linux_tun_dns,
    _flush_dns_cache,
    _is_watchdog_proc,
    _stop_targets,
    _wait_adapter_gone,
    _wait_adapter_up,
    _wait_local_port,
    _wait_local_port_free,
    get_active_tunnel,
    is_adapter_present,
    is_combo_running,
    is_geo_running,
    is_warp_fully_up,
)
from core.updater import discover_bundle_paths
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.warp import build_usque_args, get_free_warp_port

logger = logging.getLogger(__name__)

WATCHDOG_SCRIPT = PROJECT_ROOT / "tunnel_watchdog.py"
SINGBOX_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB pre-launch rotation cap


def is_watchdog_running() -> bool:
    if WATCHDOG_PID_FILE.exists():
        try:
            pid = int(WATCHDOG_PID_FILE.read_text(encoding="ascii").strip())
            if pid > 0 and psutil.pid_exists(pid) and _is_watchdog_proc(psutil.Process(pid)):
                return True
        except (OSError, ValueError, psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if _is_watchdog_proc(proc):
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return False


def stop_watchdog_only(clear_status: bool = True) -> list[str]:
    stopped: list[str] = []
    seen_pids: set[int] = set()

    if WATCHDOG_PID_FILE.exists():
        try:
            pid = int(WATCHDOG_PID_FILE.read_text(encoding="ascii").strip())
            if pid > 0 and pid != os.getpid() and psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                if _is_watchdog_proc(proc):
                    seen_pids.add(pid)
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except psutil.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    stopped.append(f"Остановлен watchdog (PID {pid})")
        except (OSError, ValueError, psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = int(proc.info["pid"])
            if pid == os.getpid() or pid in seen_pids:
                continue
            if _is_watchdog_proc(proc):
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except psutil.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                stopped.append(f"Остановлен watchdog (PID {pid})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    try:
        WATCHDOG_PID_FILE.unlink(missing_ok=True)
    except OSError:
        pass
    if clear_status:
        try:
            TUNNEL_STATUS_FILE.unlink(missing_ok=True)
        except OSError:
            pass
    return stopped


def start_watchdog_detached() -> tuple[bool, str]:
    if not WATCHDOG_SCRIPT.exists():
        return False, "Не найден tunnel_watchdog.py."
    if is_watchdog_running():
        return True, "tunnel_watchdog уже запущен."

    # Keep sys.executable unresolved so Linux venv symlink (/opt/kalitka/venv/bin/python) loads pyvenv.cfg
    py_exe = sys.executable
    cmd = [py_exe, str(WATCHDOG_SCRIPT)]
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        if IS_WINDOWS
        else 0
    )
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
            start_new_session=IS_LINUX,
            close_fds=True,
        )
    except Exception as exc:
        logger.exception("Failed to start tunnel_watchdog: %s", exc)
        return False, f"Ошибка запуска watchdog: {exc}"

    deadline = time.perf_counter() + 1.0
    while time.perf_counter() < deadline:
        rc = proc.poll()
        if rc is not None:
            logger.error("tunnel_watchdog exited immediately (rc=%s, python=%s)", rc, py_exe)
            return False, f"Watchdog завершился сразу после запуска (код {rc})."
        time.sleep(0.2)

    if proc.poll() is None:
        logger.info("Started tunnel_watchdog detached (PID=%d, python=%s)", proc.pid, py_exe)
        return True, "Watchdog автопереключения запущен."
    rc = proc.returncode
    logger.error("tunnel_watchdog exited during startup check (rc=%s, python=%s)", rc, py_exe)
    return False, f"Watchdog завершился сразу после запуска (код {rc})."


def _rotate_singbox_log_if_needed(max_bytes: int = SINGBOX_LOG_MAX_BYTES) -> None:
    """Prevent singbox.log from growing unboundedly (sing-box itself does not rotate logs)."""
    if not SINGBOX_LOG_FILE.exists():
        return
    try:
        size = SINGBOX_LOG_FILE.stat().st_size
        if size <= max_bytes:
            return
        backup = SINGBOX_LOG_FILE.with_name(SINGBOX_LOG_FILE.name + ".old")
        os.replace(SINGBOX_LOG_FILE, backup)
        logger.info("Rotated oversized singbox.log (%d bytes -> %s)", size, backup.name)
    except OSError as exc:
        logger.debug("Could not rotate singbox.log: %s", exc)


def _write_and_validate_singbox_config(
        state: dict,
        modules: list[str],
        tunnel_mode: str,
) -> tuple[bool, Path, str]:
    """Write sing-box config with explicit default_interface, falling back to auto_detect_interface if rejected."""
    cfg_path = write_singbox_config(state, modules, tunnel_mode=tunnel_mode, use_default_interface=True)
    v_ok, v_msg = validate_singbox_config(cfg_path)
    if v_ok:
        return True, cfg_path, "OK"

    if "default_interface" in v_msg.lower():
        logger.warning(
            "sing-box check rejected default_interface (%s); retrying with auto_detect_interface=true",
            v_msg,
        )
        cfg_path = write_singbox_config(state, modules, tunnel_mode=tunnel_mode, use_default_interface=False)
        v_ok2, v_msg2 = validate_singbox_config(cfg_path)
        return v_ok2, cfg_path, v_msg2

    return False, cfg_path, v_msg


def _probe_post_start_connectivity(timeout_sec: float = 4.0) -> tuple[bool, str]:
    """Verify real outbound connectivity + DNS right after kalitka-tun comes Up."""
    last_err = ""
    for attempt in range(2):
        try:
            with httpx.Client(timeout=timeout_sec, trust_env=False, follow_redirects=False) as client:
                resp = client.get("https://www.gstatic.com/generate_204")
                if resp.status_code in (200, 204):
                    return True, ""
                last_err = f"HTTP {resp.status_code}"
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        if attempt == 0:
            time.sleep(0.8)
    return False, last_err


def _stop_tunnel_processes(clear_fakeip_db: bool = True) -> list[str]:
    stopped = stop_watchdog_only(clear_status=True)
    stopped.extend(_stop_targets((_SB_BIN, _USQUE_BIN)))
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
    stopped.append("Кэш DNS (включая FakeIP) очищен.")
    return stopped


def stop_warp_only(clear_fakeip_db: bool = True) -> list[str]:
    """Stop sing-box + usque + watchdog, wait for TUN removal, and flush FakeIP DNS cache."""
    logger.info("Stopping WARP (sing-box + usque)...")
    return _stop_tunnel_processes(clear_fakeip_db=clear_fakeip_db)


def stop_geo_only(clear_fakeip_db: bool = True) -> tuple[bool, str]:
    """Stop standalone Subscription sing-box TUN cleanly."""
    logger.info("Stopping Subscription (sing-box)...")
    _stop_tunnel_processes(clear_fakeip_db=clear_fakeip_db)
    return True, "Подписка остановлена (теперь можно безопасно включать сторонний VPN или WARP)."


def stop_combo_only(clear_fakeip_db: bool = True) -> list[str]:
    """Stop WARP + Subscription combo (watchdog + sing-box + usque) cleanly."""
    logger.info("Stopping WARP+Subscription combo (watchdog + sing-box + usque)...")
    return _stop_tunnel_processes(clear_fakeip_db=clear_fakeip_db)


def _spawn_singbox_detached(cfg_path: Path) -> subprocess.Popen:
    _rotate_singbox_log_if_needed()
    sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
    if IS_LINUX:
        return subprocess.Popen(
            sb_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    return subprocess.Popen(sb_cmd, creationflags=flags, close_fds=True)


def _diagnose_singbox_exit(cfg_path: Path, returncode: int | None) -> str:
    """Log exit code and sing-box check output when sing-box fails before opening its log file."""
    v_ok, v_msg = validate_singbox_config(cfg_path)
    if not v_ok:
        logger.error("sing-box exited (rc=%s); config validation failed: %s", returncode, v_msg)
        return f"{_SB_BIN} завершился с кодом {returncode}: {v_msg}"
    logger.error("sing-box exited immediately (rc=%s); check singbox.log", returncode)
    return f"{_SB_BIN} завершился с кодом {returncode}. Проверьте лог singbox.log."


def _format_post_start_warning(mode: str) -> str:
    ok, err = _probe_post_start_connectivity(timeout_sec=4.0)
    if ok:
        logger.info("Post-start connectivity probe via kalitka-tun (%s): OK", mode)
        return ""
    logger.warning("Post-start connectivity probe via kalitka-tun (%s) failed: %s", mode, err)
    return (
        f"\n[!] Внимание: kalitka-tun поднят, но тестовый запрос после старта не прошёл ({err}). "
        "Проверьте интернет, активные сторонние VPN (например, Happ) или логи singbox.log."
    )


def restart_singbox_only(
        enabled_modules: list[str] | None = None,
        tunnel_mode: str | None = None,
) -> tuple[bool, str]:
    """Restart ONLY sing-box (keeps usque, winws2/nfqws2, tg-ws-proxy, watchdog and singbox_cache.db intact)."""
    if not SINGBOX_EXE.exists():
        return False, f"{_SB_BIN} не найден."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or []) if m != "discord"]
    mode = tunnel_mode if tunnel_mode in ("warp", "geo", *COMBO_TUNNEL_MODES) else (get_active_tunnel(state) or "warp")

    v_ok, cfg_path, v_msg = _write_and_validate_singbox_config(state, modules, mode)
    if not v_ok:
        logger.error("Refusing to reload sing-box (%s): invalid config: %s", mode, v_msg)
        return False, f"Ошибка конфигурации sing-box: {v_msg}"

    _stop_targets((_SB_BIN,))
    if is_adapter_present("kalitka-tun"):
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)

    logger.info("Reloading sing-box only (mode=%s): %s", mode, cfg_path)
    sb_proc = _spawn_singbox_detached(cfg_path)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        if IS_LINUX:
            _configure_linux_tun_dns("kalitka-tun")
        if mode in COMBO_TUNNEL_MODES and not is_watchdog_running():
            start_watchdog_detached()
        warn_note = _format_post_start_warning(mode)
        logger.info("sing-box reloaded (%s); kalitka-tun Up in %.2fs", mode, elapsed)
        return True, f"sing-box перезапущен ({elapsed:.1f} с, FakeIP кэш сохранён).{warn_note}"
    if sb_proc.poll() is not None:
        return False, _diagnose_singbox_exit(cfg_path, sb_proc.returncode)
    logger.warning("sing-box reloaded (%s), but kalitka-tun did not become Up within 25s", mode)
    return False, "sing-box запущен, но kalitka-tun не стал Up за 25 сек. Проверьте singbox.log."


def _start_usque_and_singbox(
        *,
        state: dict,
        modules: list[str],
        tunnel_mode: str,
) -> tuple[bool, str, int]:
    """Shared launcher for WARP standalone and WARP+Subscription combo modes."""
    from core.autostart import is_autostart_installed, update_autostart_scripts_if_installed

    stop_watchdog_only(clear_status=True)
    _stop_targets((_SB_BIN, _USQUE_BIN))
    if is_adapter_present("kalitka-tun"):
        logger.info("Waiting for stale kalitka-tun adapter to be released...")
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

    state["active_tunnel"] = tunnel_mode
    state["enabled_modules"] = modules
    save_state(state)

    v_ok, cfg_path, v_msg = _write_and_validate_singbox_config(state, modules, tunnel_mode)
    if not v_ok:
        logger.error("Generated sing-box config (%s) failed check: %s", tunnel_mode, v_msg)
        return False, f"Ошибка конфигурации sing-box: {v_msg}", warp_port

    flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS",
                                                                  0)) if IS_WINDOWS else 0

    usque_cmd = [str(USQUE_EXE)] + build_usque_args(state, socks_port=warp_port)
    logger.info("Starting usque (%s): %s", tunnel_mode, usque_cmd)
    with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
        usque_proc = subprocess.Popen(
            usque_cmd,
            stdin=subprocess.DEVNULL if IS_LINUX else None,
            stdout=lf,
            stderr=subprocess.STDOUT,
            creationflags=flags,
            start_new_session=IS_LINUX,
            close_fds=True,
        )

    if not _wait_local_port(warp_port, timeout_sec=5.0, proc=usque_proc):
        rc = usque_proc.poll()
        _stop_targets((_USQUE_BIN,))
        if rc is not None:
            return False, f"{_USQUE_BIN} завершился сразу (код {rc}) на порту {warp_port}. Проверьте {USQUE_LOG_FILE}.", warp_port
        return False, f"{_USQUE_BIN} не открыл локальный SOCKS5 порт {warp_port}. Проверьте {USQUE_LOG_FILE}.", warp_port

    time.sleep(0.4)
    logger.info("Starting sing-box (%s): %s", tunnel_mode, cfg_path)
    sb_proc = _spawn_singbox_detached(cfg_path)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        if IS_LINUX:
            _configure_linux_tun_dns("kalitka-tun")
        if usque_proc.poll() is not None:
            return False, f"kalitka-tun поднялся, но {_USQUE_BIN} завершился (код {usque_proc.returncode}). Проверьте {USQUE_LOG_FILE}.", warp_port
        if tunnel_mode in COMBO_TUNNEL_MODES:
            start_watchdog_detached()
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        warn_note = _format_post_start_warning(tunnel_mode)
        logger.info("kalitka-tun came Up in %.2fs (mode=%s, usque port %d)", elapsed, tunnel_mode, warp_port)
        return True, f"{elapsed:.1f} с{warn_note}", warp_port

    if sb_proc.poll() is not None:
        return False, _diagnose_singbox_exit(cfg_path, sb_proc.returncode), warp_port
    logger.warning("sing-box started (%s), but kalitka-tun did not become Up within 25s", tunnel_mode)
    return False, "sing-box запущен, но интерфейс kalitka-tun не появился/не стал Up за 25 сек. Проверьте лог singbox.log.", warp_port


def start_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start standalone WARP (usque -> sing-box) in detached background."""
    if not USQUE_EXE.exists():
        return False, f"{_USQUE_BIN} не найден. Переустановите WARP или обновите компоненты."
    if not SINGBOX_EXE.exists():
        return False, f"{_SB_BIN} не найден. Переустановите WARP или обновите компоненты."
    if not WARP_CONFIG_FILE.exists():
        return False, "Не найден warp_config.json. Сначала выполните настройку WARP."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["warp"]) if m != "discord"]
    if "warp" not in modules:
        modules.append("warp")

    if is_warp_fully_up() and get_active_tunnel(state) == "warp":
        return True, "WARP (usque + sing-box TUN) уже запущен и работает."

    ok, detail, warp_port = _start_usque_and_singbox(state=state, modules=modules, tunnel_mode="warp")
    if ok:
        elapsed_part, sep, warn_part = detail.partition("\n")
        return True, f"WARP (usque + sing-box kalitka-tun) успешно запущен ({elapsed_part}, порт {warp_port}).{sep}{warn_part}"
    return False, detail


def restart_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    stop_warp_only(clear_fakeip_db=True)
    return start_warp_only(enabled_modules)


def start_combo_only(combo_mode: str, enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start seamless WARP + Subscription combo (usque + sing-box + tunnel_watchdog)."""
    if combo_mode not in COMBO_TUNNEL_MODES:
        return False, f"Некорректный режим связки: {combo_mode}"
    if not USQUE_EXE.exists():
        return False, f"{_USQUE_BIN} не найден. Переустановите WARP или обновите компоненты."
    if not SINGBOX_EXE.exists():
        return False, f"{_SB_BIN} не найден. Обновите компоненты."
    if not WARP_CONFIG_FILE.exists():
        return False, "Не найден warp_config.json. Сначала настройте модуль WARP."
    if not GEO_OUTBOUNDS_FILE.exists():
        return False, "Не найдены серверы Подписки. Сначала настройте модуль Подписка."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or []) if m != "discord"]
    for req in ("warp", "geo"):
        if req not in modules:
            modules.append(req)

    if is_combo_running(state) and get_active_tunnel(state) == combo_mode:
        if not is_watchdog_running():
            start_watchdog_detached()
        return True, "Связка WARP + Подписка уже запущена и работает."

    ok, detail, warp_port = _start_usque_and_singbox(state=state, modules=modules, tunnel_mode=combo_mode)
    if ok:
        label = "WARP → Подписка" if combo_mode == "warp_geo" else "Подписка → WARP"
        elapsed_part, sep, warn_part = detail.partition("\n")
        return True, f"Связка ({label}, режим Б) успешно запущена ({elapsed_part}, usque:{warp_port}).{sep}{warn_part}"
    return False, detail


def restart_combo_only(
        combo_mode: str | None = None,
        enabled_modules: list[str] | None = None,
) -> tuple[bool, str]:
    state = load_state()
    mode = combo_mode if combo_mode in COMBO_TUNNEL_MODES else get_active_tunnel(state)
    if mode not in COMBO_TUNNEL_MODES:
        mode = "warp_geo"
    stop_combo_only(clear_fakeip_db=True)
    return start_combo_only(mode, enabled_modules)


def start_geo_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start standalone Subscription (sing-box only, no usque); stops WARP/combo if running."""
    from core.autostart import is_autostart_installed, update_autostart_scripts_if_installed

    if not SINGBOX_EXE.exists():
        return False, f"{_SB_BIN} не найден. Переустановите Подписку или обновите компоненты."
    if not GEO_OUTBOUNDS_FILE.exists():
        return False, "Серверы Подписки ещё не отобраны. Выполните установку или «Переустановить»."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["geo"]) if m != "discord"]
    if "geo" not in modules:
        modules.append("geo")

    if get_active_tunnel(state) == "geo" and is_geo_running(state):
        return True, "Подписка (sing-box kalitka-tun) уже запущена и работает."

    stop_watchdog_only(clear_status=True)
    _stop_targets((_SB_BIN, _USQUE_BIN))
    if is_adapter_present("kalitka-tun"):
        logger.info("Waiting for stale kalitka-tun adapter to be released...")
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)
    _flush_dns_cache()

    state["active_tunnel"] = "geo"
    state["enabled_modules"] = modules
    save_state(state)

    v_ok, cfg_path, v_msg = _write_and_validate_singbox_config(state, modules, "geo")
    if not v_ok:
        logger.error("Generated sing-box config (geo) failed check: %s", v_msg)
        return False, f"Ошибка конфигурации sing-box: {v_msg}"

    logger.info("Starting standalone Subscription sing-box: %s", cfg_path)
    sb_proc = _spawn_singbox_detached(cfg_path)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        if IS_LINUX:
            _configure_linux_tun_dns("kalitka-tun")
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        warn_note = _format_post_start_warning("geo")
        logger.info("kalitka-tun came Up in %.2fs (Subscription mode)", elapsed)
        return True, f"Подписка (sing-box kalitka-tun) успешно запущена ({elapsed:.1f} с).{warn_note}"

    if sb_proc.poll() is not None:
        return False, _diagnose_singbox_exit(cfg_path, sb_proc.returncode)
    logger.warning("sing-box started (geo), but kalitka-tun did not become Up within 25s")
    return False, "sing-box запущен, но интерфейс kalitka-tun не появился/не стал Up за 25 сек. Проверьте лог singbox.log."


def restart_geo_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Reload Subscription routes via sing-box (keeps FakeIP cache if already running in geo mode)."""
    from core.autostart import is_autostart_installed, update_autostart_scripts_if_installed

    if not GEO_OUTBOUNDS_FILE.exists():
        return False, "Серверы Подписки ещё не отобраны. Выполните установку или «Переустановить»."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["geo"]) if m != "discord"]
    if "geo" not in modules:
        modules.append("geo")

    if get_active_tunnel(state) == "geo" and is_geo_running(state):
        ok, msg = restart_singbox_only(modules, tunnel_mode="geo")
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), modules)
        if ok:
            _, sep, warn_part = msg.partition("\n")
            return True, f"Подписка перезапущена (маршруты обновлены, FakeIP кэш сохранён).{sep}{warn_part}"
        return False, msg

    return start_geo_only(modules)
