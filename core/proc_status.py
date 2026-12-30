from __future__ import annotations

import json
import logging
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from config.settings import (
    APP_DIR,
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    SINGBOX_EXE,
    TG_PROXY_EXE,
    USQUE_EXE,
    WARP_CONFIG_FILE,
    load_state,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS
from modules.telegram import check_tg_proxy_alive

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
