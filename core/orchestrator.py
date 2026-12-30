from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import psutil

from config.settings import (
    APP_DIR,
    AUTOSTART_TASK_NAME,
    BG_RUNNER_PS1,
    COMBO_TUNNEL_MODES,
    GEO_BG_RUNNER_PS1,
    GEO_LAUNCH_VBS,
    GEO_OUTBOUNDS_FILE,
    GEO_TASK_NAME,
    LAUNCH_VBS,
    LINUX_BG_RUNNER_SH,
    LINUX_BG_STOP_SH,
    LOGS_DIR,
    PROJECT_ROOT,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CACHE_DB,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    SINGBOX_LOG_FILE,
    TG_PROXY_EXE,
    TUNNEL_STATUS_FILE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    WATCHDOG_PID_FILE,
    load_state,
    save_state,
)
from core.engine import Winws2Engine, build_winws2_args
from core.linux_firewall import (
    DEFAULT_FWMARK,
    FWMARK_RULE_PREF,
    apply_kalitka_nftables,
    remove_kalitka_nftables,
    render_kalitka_nft_script,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.updater import BundlePaths, discover_bundle_paths
from modules.discord import build_discord_raw_args
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import build_tg_proxy_args, check_tg_proxy_alive, ensure_tg_proxy_running
from modules.warp import build_usque_args, get_free_warp_port
from modules.youtube import build_youtube_raw_args

logger = logging.getLogger(__name__)

_DPI_BIN = "nfqws2" if IS_LINUX else "winws2.exe"
_TG_BIN = TG_PROXY_EXE.name
_USQUE_BIN = USQUE_EXE.name
_SB_BIN = SINGBOX_EXE.name
_DENO_BIN = "deno" if IS_LINUX else "deno.exe"

OUR_BINARIES = (_DPI_BIN, _TG_BIN, _USQUE_BIN, _SB_BIN)
ALL_APP_BINARIES = (*OUR_BINARIES, _DENO_BIN)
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

WATCHDOG_SCRIPT = PROJECT_ROOT / "tunnel_watchdog.py"
SINGBOX_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB pre-launch rotation cap

LINUX_SERVICE_NAME = "kalitka.service"
LINUX_SERVICE_UNIT = Path("/etc/systemd/system/kalitka.service")
LINUX_GEO_SERVICE_UNIT = Path("/etc/systemd/system/kalitka-geo.service")
LINUX_GEO_TIMER_NAME = "kalitka-geo.timer"
LINUX_GEO_TIMER_UNIT = Path("/etc/systemd/system/kalitka-geo.timer")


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
        if IS_WINDOWS:
            app_root = str(APP_DIR.resolve()).lower().rstrip("\\/")
            return str(Path(exe).resolve()).lower().startswith(app_root + "\\")
        app_root = str(APP_DIR.resolve()).rstrip("/")
        return str(Path(exe).resolve()).startswith(app_root + "/")
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def _is_watchdog_proc(proc: psutil.Process) -> bool:
    try:
        cmdline = " ".join(proc.cmdline() or []).lower()
        return "tunnel_watchdog.py" in cmdline
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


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
    """Return the active tunnel mode: 'warp', 'geo', 'warp_geo', 'geo_warp', or ''."""
    st = state if state is not None else load_state()
    modules = list(st.get("enabled_modules") or [])
    saved = str(st.get("active_tunnel") or "")
    has_warp = "warp" in modules and WARP_CONFIG_FILE.exists()
    has_geo = "geo" in modules and GEO_OUTBOUNDS_FILE.exists()

    if saved in COMBO_TUNNEL_MODES and has_warp and has_geo:
        return saved
    if saved == "geo" and has_geo:
        return "geo"
    if saved == "warp" and has_warp:
        return "warp"
    if has_geo and not has_warp:
        return "geo"
    if has_warp:
        return "warp"
    if has_geo:
        return "geo"
    return ""


def is_adapter_present(adapter_name: str = "kalitka-tun") -> bool:
    if IS_LINUX:
        if not shutil.which("ip"):
            return False
        try:
            res = subprocess.run(["ip", "link", "show", "dev", adapter_name], capture_output=True, timeout=4)
            return res.returncode == 0
        except Exception:
            return False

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
    if IS_LINUX:
        if not shutil.which("ip"):
            return False
        try:
            res = subprocess.run(
                ["ip", "-j", "link", "show", "dev", adapter_name],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return False
            data = json.loads(res.stdout)
            if isinstance(data, list) and data:
                flags = [str(f).upper() for f in (data[0].get("flags") or [])]
                state = str(data[0].get("operstate") or "").upper()
                return "UP" in flags or state == "UP"
        except Exception:
            pass
        return False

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


def _configure_linux_tun_dns(adapter_name: str = "kalitka-tun") -> None:
    """Point systemd-resolved to sing-box TUN so home DHCP routers (192.168.x.x) do not bypass FakeIP."""
    if not IS_LINUX or not shutil.which("resolvectl"):
        return
    if not Path("/run/systemd/resolve").exists():
        return
    try:
        subprocess.run(["resolvectl", "dns", adapter_name, "172.19.0.2"], capture_output=True, timeout=5)
        subprocess.run(["resolvectl", "domain", adapter_name, "~."], capture_output=True, timeout=5)
        subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=5)
        logger.info("Configured systemd-resolved DNS routing via %s (172.19.0.2)", adapter_name)
    except Exception as exc:
        logger.debug("resolvectl config warning for %s: %s", adapter_name, exc)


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
    if not IS_WINDOWS:
        return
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
    stopped = stop_watchdog_only(clear_status=True)
    stopped.extend(_stop_targets((_SB_BIN, _USQUE_BIN, _TG_BIN, _DPI_BIN)))
    if any(_SB_BIN in s for s in stopped):
        _wait_adapter_gone("kalitka-tun", timeout_sec=6.0)
    if IS_LINUX:
        remove_kalitka_nftables()
    elif any(_DPI_BIN in s for s in stopped):
        _release_idle_windivert()
    return stopped


def _flush_dns_cache() -> None:
    if IS_LINUX:
        if shutil.which("resolvectl"):
            try:
                subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=4)
            except Exception:
                pass
        return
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


def is_youtube_running() -> bool:
    return bool(get_combine_status().get(_DPI_BIN))


def is_telegram_proxy_running() -> bool:
    state = load_state()
    port = int(state.get("tg_port") or 1443)
    return bool(get_combine_status().get(_TG_BIN)) and check_tg_proxy_alive(port)


def is_warp_running() -> tuple[bool, bool, bool]:
    """Return (usque_alive, singbox_alive, kalitka_tun_up)."""
    st = get_combine_status()
    return bool(st.get(_USQUE_BIN)), bool(st.get(_SB_BIN)), is_adapter_up("kalitka-tun")


def is_warp_fully_up() -> bool:
    u_alive, sb_alive, tun_up = is_warp_running()
    return u_alive and sb_alive and tun_up


def is_combo_running(state: dict | None = None) -> bool:
    st = state if state is not None else load_state()
    if get_active_tunnel(st) not in COMBO_TUNNEL_MODES:
        return False
    if not WARP_CONFIG_FILE.exists() or not GEO_OUTBOUNDS_FILE.exists():
        return False
    return is_warp_fully_up()


def is_geo_running(state: dict | None = None) -> bool:
    st = state if state is not None else load_state()
    active_tunnel = get_active_tunnel(st)
    if not GEO_OUTBOUNDS_FILE.exists():
        return False
    u_alive, sb_alive, tun_up = is_warp_running()
    if active_tunnel in COMBO_TUNNEL_MODES:
        return u_alive and sb_alive and tun_up
    if active_tunnel != "geo":
        return False
    return (not u_alive) and sb_alive and tun_up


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


def _is_systemd_unit_enabled(unit_name: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        res = subprocess.run(["systemctl", "is-enabled", unit_name], capture_output=True, text=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def is_autostart_installed() -> bool:
    if IS_LINUX:
        return LINUX_SERVICE_UNIT.exists() and _is_systemd_unit_enabled(LINUX_SERVICE_NAME)
    return _is_task_installed(AUTOSTART_TASK_NAME)


def is_geo_updater_installed() -> bool:
    if IS_LINUX:
        return LINUX_GEO_TIMER_UNIT.exists() and _is_systemd_unit_enabled(LINUX_GEO_TIMER_NAME)
    return _is_task_installed(GEO_TASK_NAME)


def remove_combine_autostart() -> str:
    if IS_LINUX:
        if not LINUX_SERVICE_UNIT.exists() and not _is_systemd_unit_enabled(LINUX_SERVICE_NAME):
            return "Автозапуск systemd (kalitka.service) не был установлен."
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", LINUX_SERVICE_NAME], capture_output=True, timeout=10)
        try:
            LINUX_SERVICE_UNIT.unlink(missing_ok=True)
        except OSError:
            pass
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        return "Автозапуск systemd (kalitka.service) отключён и удалён."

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
    if IS_LINUX:
        if not LINUX_GEO_TIMER_UNIT.exists() and not LINUX_GEO_SERVICE_UNIT.exists():
            return "Таймер обновления подписки не был установлен."
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", "--now", LINUX_GEO_TIMER_NAME], capture_output=True, timeout=10)
        for p in (LINUX_GEO_TIMER_UNIT, LINUX_GEO_SERVICE_UNIT):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        return f"Таймер автообновления '{LINUX_GEO_TIMER_NAME}' удалён."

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
    """Install hidden scheduled refresh every 5 min (hourly refresh + emergency 0-alive reload)."""
    script_path = PROJECT_ROOT / "geo_refresh.py"
    # Keep sys.executable unresolved so Linux venv symlink stays bound to /opt/kalitka/venv
    py_exe = Path(sys.executable)

    if IS_LINUX:
        if not shutil.which("systemctl"):
            return False, "systemd (systemctl) не найден в системе."
        service_body = (
            "[Unit]\n"
            "Description=Kalitka Subscription Auto-Refresh\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"WorkingDirectory={PROJECT_ROOT}\n"
            f"ExecStart={shlex.quote(str(py_exe))} {shlex.quote(str(script_path))} --tick\n"
        )
        timer_body = (
            "[Unit]\n"
            "Description=Run Kalitka Subscription Auto-Refresh every 5 minutes\n\n"
            "[Timer]\n"
            "OnBootSec=1min\n"
            "OnUnitActiveSec=5min\n"
            "Persistent=true\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        LINUX_GEO_SERVICE_UNIT.parent.mkdir(parents=True, exist_ok=True)
        LINUX_GEO_SERVICE_UNIT.write_text(service_body, encoding="utf-8")
        LINUX_GEO_TIMER_UNIT.write_text(timer_body, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        res = subprocess.run(
            ["systemctl", "enable", "--now", LINUX_GEO_TIMER_NAME],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip()
            return False, f"Ошибка включения {LINUX_GEO_TIMER_NAME}: {err}"
        return True, f"Таймер автообновления подписки '{LINUX_GEO_TIMER_NAME}' установлен (каждые 5 мин, обновление раз в час)."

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


def _write_linux_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(state)
    # Keep sys.executable unresolved so Linux venv symlink stays bound to /opt/kalitka/venv
    py_exe = sys.executable
    mark_spec = f"{hex(DEFAULT_FWMARK)}/{hex(DEFAULT_FWMARK)}"

    lines: list[str] = [
        "#!/usr/bin/env bash",
        "set -u",
        f"mkdir -p {shlex.quote(str(LOGS_DIR))}",
        f"{shlex.quote(py_exe)} -c 'import sys; sys.path.insert(0, {shlex.quote(str(PROJECT_ROOT))}); from core.orchestrator import stop_all_combine_processes; stop_all_combine_processes()' >/dev/null 2>&1 || true",
    ]

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            nft_script = render_kalitka_nft_script()
            dpi_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
            dpi_cmd = " ".join(shlex.quote(tok) for tok in [str(bundle.winws2_exe), *dpi_args])
            lines.extend([
                "nft delete table inet kalitka >/dev/null 2>&1 || true",
                "nft -f - <<'KALITKA_NFT'",
                nft_script.rstrip("\n"),
                "KALITKA_NFT",
                f"ip -4 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -6 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -4 rule add fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -6 rule add fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"cd {shlex.quote(str(bundle.winws2_exe.parent))}",
                f"nohup {dpi_cmd} </dev/null >/dev/null 2>&1 &",
                "sleep 0.9",
            ])

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_args = build_tg_proxy_args(state, with_log_file=True)
        tg_cmd = " ".join(shlex.quote(tok) for tok in [str(TG_PROXY_EXE), *tg_args])
        lines.append(f"nohup {tg_cmd} </dev/null >/dev/null 2>&1 &")

    if tunnel in ("warp", *COMBO_TUNNEL_MODES) and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_args = build_usque_args(state)
        usque_cmd = " ".join(shlex.quote(tok) for tok in [str(USQUE_EXE), *usque_args])
        warp_port = int(state.get("warp_socks_port") or 1080)
        lines.extend([
            f"nohup {usque_cmd} </dev/null >{shlex.quote(str(USQUE_LOG_FILE))} 2>&1 &",
            f"for _i in $(seq 1 20); do {shlex.quote(py_exe)} -c 'import socket; s=socket.create_connection((\"127.0.0.1\", {warp_port}), 0.3); s.close()' >/dev/null 2>&1 && break; sleep 0.25; done",
            "sleep 0.4",
        ])
        if SINGBOX_EXE.exists():
            write_singbox_config(state, active, tunnel_mode=tunnel)
            sb_cmd = " ".join(shlex.quote(tok) for tok in [str(SINGBOX_EXE), "run", "-c", str(SINGBOX_CONFIG_FILE)])
            lines.extend([
                f"nohup {sb_cmd} </dev/null >/dev/null 2>&1 &",
                "for _i in $(seq 1 40); do ip link show dev kalitka-tun >/dev/null 2>&1 && break; sleep 0.5; done",
                "if command -v resolvectl >/dev/null 2>&1 && [ -d /run/systemd/resolve ]; then",
                '    resolvectl dns kalitka-tun 172.19.0.2 >/dev/null 2>&1 || true',
                '    resolvectl domain kalitka-tun "~." >/dev/null 2>&1 || true',
                "    resolvectl flush-caches >/dev/null 2>&1 || true",
                "fi",
            ])
            if tunnel in COMBO_TUNNEL_MODES and WATCHDOG_SCRIPT.exists():
                wd_cmd = " ".join(shlex.quote(tok) for tok in [py_exe, str(WATCHDOG_SCRIPT)])
                lines.append(f"cd {shlex.quote(str(PROJECT_ROOT))} && nohup {wd_cmd} </dev/null >/dev/null 2>&1 &")
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        write_singbox_config(state, active, tunnel_mode="geo")
        sb_cmd = " ".join(shlex.quote(tok) for tok in [str(SINGBOX_EXE), "run", "-c", str(SINGBOX_CONFIG_FILE)])
        lines.extend([
            f"nohup {sb_cmd} </dev/null >/dev/null 2>&1 &",
            "for _i in $(seq 1 40); do ip link show dev kalitka-tun >/dev/null 2>&1 && break; sleep 0.5; done",
            "if command -v resolvectl >/dev/null 2>&1 && [ -d /run/systemd/resolve ]; then",
            '    resolvectl dns kalitka-tun 172.19.0.2 >/dev/null 2>&1 || true',
            '    resolvectl domain kalitka-tun "~." >/dev/null 2>&1 || true',
            "    resolvectl flush-caches >/dev/null 2>&1 || true",
            "fi",
        ])

    LINUX_BG_RUNNER_SH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(LINUX_BG_RUNNER_SH, 0o755)

    stop_lines = [
        "#!/usr/bin/env bash",
        "set -u",
        f"{shlex.quote(py_exe)} -c 'import sys; sys.path.insert(0, {shlex.quote(str(PROJECT_ROOT))}); from core.orchestrator import stop_all_combine_processes; stop_all_combine_processes()' >/dev/null 2>&1 || true",
        f"ip -4 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
        f"ip -6 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
        "nft delete table inet kalitka >/dev/null 2>&1 || true",
        "if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches >/dev/null 2>&1 || true; fi",
    ]
    LINUX_BG_STOP_SH.write_text("\n".join(stop_lines) + "\n", encoding="utf-8")
    os.chmod(LINUX_BG_STOP_SH, 0o755)


def _write_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    """Generate platform startup scripts (bg-runner.sh on Linux or bg-runner.ps1 + launch-hidden.vbs on Windows)."""
    if IS_LINUX:
        _write_linux_autostart_scripts(bundle, state, enabled_modules)
        return

    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(state)
    py_exe = sys.executable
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

    if tunnel in ("warp", *COMBO_TUNNEL_MODES) and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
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
            write_singbox_config(state, active, tunnel_mode=tunnel)
            sb_arg_str = subprocess.list2cmdline(["run", "-c", str(SINGBOX_CONFIG_FILE)])
            lines.extend([
                f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
                f'$sbArgStr = {_ps_quote(sb_arg_str)}',
                'Start-Process -FilePath $sbExe -ArgumentList $sbArgStr -WindowStyle Hidden',
            ])
            if tunnel in COMBO_TUNNEL_MODES and WATCHDOG_SCRIPT.exists():
                wd_arg_str = subprocess.list2cmdline([str(WATCHDOG_SCRIPT)])
                lines.extend([
                    'Start-Sleep -Seconds 2',
                    f'$wdPy = {_ps_quote(py_exe)}',
                    f'$wdDir = {_ps_quote(str(PROJECT_ROOT))}',
                    f'$wdArgs = {_ps_quote(wd_arg_str)}',
                    'Start-Process -FilePath $wdPy -WorkingDirectory $wdDir -ArgumentList $wdArgs -WindowStyle Hidden',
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
    """Regenerate autostart scripts in place when autostart entry is already installed."""
    if not is_autostart_installed():
        return False
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)
    return True


def install_combine_autostart(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Install autostart (Task Scheduler on Windows, systemd kalitka.service on Linux) and start."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)

    if IS_LINUX:
        if not shutil.which("systemctl"):
            return False, "systemd (systemctl) не найден в системе."
        unit_body = (
            "[Unit]\n"
            "Description=Kalitka DPI Bypass & Routing\n"
            "After=network-online.target systemd-resolved.service\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "KillMode=none\n"
            f"ExecStart=/bin/bash {shlex.quote(str(LINUX_BG_RUNNER_SH))}\n"
            f"ExecStop=/bin/bash {shlex.quote(str(LINUX_BG_STOP_SH))}\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        LINUX_SERVICE_UNIT.parent.mkdir(parents=True, exist_ok=True)
        LINUX_SERVICE_UNIT.write_text(unit_body, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        en = subprocess.run(["systemctl", "enable", LINUX_SERVICE_NAME], capture_output=True, text=True, timeout=10)
        if en.returncode != 0:
            err = (en.stderr or en.stdout).strip()
            return False, f"Ошибка регистрации автозапуска {LINUX_SERVICE_NAME}: {err}"

        if "geo" in active:
            install_geo_updater_task()
        elif is_geo_updater_installed():
            remove_geo_updater_task()

        stop_all_combine_processes()
        st_res = subprocess.run(["systemctl", "restart", LINUX_SERVICE_NAME], capture_output=True, text=True,
                                timeout=45)
        if st_res.returncode != 0:
            err = (st_res.stderr or st_res.stdout).strip()
            return False, f"Автозапуск включён, но старт {LINUX_SERVICE_NAME} вернул ошибку: {err}"
        if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
            _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
            _configure_linux_tun_dns("kalitka-tun")
        return True, f"Автозапуск systemd '{LINUX_SERVICE_NAME}' установлен и запущен!"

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
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
    else:
        time.sleep(2.0)
    return True, f"Автозапуск '{AUTOSTART_TASK_NAME}' установлен (скрытый режим, правильный порядок запуска) и запущен!"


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
