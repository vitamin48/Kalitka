from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import tempfile
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import psutil

from config.settings import (
    APP_DIR,
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    TUNNEL_STATUS_FILE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    WATCHDOG_LOG_FILE,
    WATCHDOG_PID_FILE,
    ensure_app_dirs,
    load_state,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS
from modules.warp import build_usque_args

PRIMARY_CHECK_INTERVAL_SEC = 60.0
FAIL_RETRY_SEC = 10.0
FAIL_THRESHOLD = 2
RECOVERY_SUCCESS_THRESHOLD = 3
RESERVE_GEO_CHECK_INTERVAL_SEC = 3600.0
RESERVE_WARP_CHECK_INTERVAL_SEC = 3600.0
USQUE_RESTART_COOLDOWN_SEC = 60.0
API_RETRY_SLEEP_SEC = 10.0
CLASH_DELAY_TIMEOUT_MS = 4000
DELAY_PROBE_URL = "https://www.gstatic.com/generate_204"

_running = True


def _setup_watchdog_logger() -> logging.Logger:
    ensure_app_dirs()
    logger = logging.getLogger("kalitka.watchdog")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(WATCHDOG_LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s", "%Y-%m-%d %H:%M:%S"))
        logger.addHandler(handler)
    return logger


def _handle_stop_signal(_signum: int, _frame: Any) -> None:
    global _running
    _running = False


def read_watchdog_pid() -> int | None:
    if not WATCHDOG_PID_FILE.exists():
        return None
    try:
        raw = WATCHDOG_PID_FILE.read_text(encoding="ascii").strip()
        pid = int(raw)
        return pid if pid > 0 else None
    except (OSError, ValueError):
        return None


def is_watchdog_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0 or not psutil.pid_exists(pid):
        return False
    try:
        proc = psutil.Process(pid)
        cmdline = " ".join(proc.cmdline() or []).lower()
        return "tunnel_watchdog.py" in cmdline
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def is_watchdog_running() -> bool:
    return is_watchdog_pid_alive(read_watchdog_pid())


def read_tunnel_status() -> dict[str, Any]:
    if not TUNNEL_STATUS_FILE.exists():
        return {}
    try:
        data = json.loads(TUNNEL_STATUS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_tunnel_status_atomic(payload: dict[str, Any]) -> None:
    ensure_app_dirs()
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(APP_DIR),
                prefix="tun_status_",
                suffix=".tmp",
                delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(text)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, TUNNEL_STATUS_FILE)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_own_pid() -> None:
    ensure_app_dirs()
    WATCHDOG_PID_FILE.write_text(str(os.getpid()), encoding="ascii")


def _cleanup_own_pid() -> None:
    if read_watchdog_pid() == os.getpid():
        try:
            WATCHDOG_PID_FILE.unlink(missing_ok=True)
        except OSError:
            pass


def _is_own_usque_running() -> bool:
    target_name = USQUE_EXE.name.lower()
    app_root = str(APP_DIR.resolve()).lower().rstrip("\\/")
    sep = "\\" if IS_WINDOWS else "/"
    for proc in psutil.process_iter(["name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name != target_name:
                continue
            exe = proc.info.get("exe") or ""
            if exe and str(Path(exe).resolve()).lower().startswith(app_root + sep):
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return False


def _try_restart_usque(state: dict[str, Any], logger: logging.Logger) -> bool:
    if not USQUE_EXE.exists() or not WARP_CONFIG_FILE.exists():
        return False
    port = int(state.get("warp_socks_port") or 1080)
    cmd = [str(USQUE_EXE)] + build_usque_args(state, socks_port=port)
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        if IS_WINDOWS
        else 0
    )
    try:
        logger.warning("usque is not running in combo mode; restarting on port %d...", port)
        with USQUE_LOG_FILE.open("a", encoding="utf-8") as lf:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL if IS_LINUX else None,
                stdout=lf,
                stderr=subprocess.STDOUT,
                creationflags=flags,
                start_new_session=IS_LINUX,
                close_fds=True,
            )
        return True
    except Exception as exc:
        logger.error("Failed to restart usque: %s", exc)
        return False


def _clash_headers(state: dict[str, Any]) -> dict[str, str]:
    secret = str(state.get("geo_clash_api_secret") or "").strip()
    return {"Authorization": f"Bearer {secret}"} if secret else {}


def _clash_base_url(state: dict[str, Any]) -> str:
    port = int(state.get("geo_clash_api_port") or 9090)
    return f"http://127.0.0.1:{port}"


def _clash_get_proxies(client: httpx.Client, base_url: str, headers: dict[str, str]) -> dict[str, Any] | None:
    try:
        resp = client.get(f"{base_url}/proxies", headers=headers, timeout=3.0)
        if resp.status_code != 200:
            return None
        proxies = (resp.json() or {}).get("proxies")
        return proxies if isinstance(proxies, dict) else None
    except Exception:
        return None


def _clash_probe_delay(
        client: httpx.Client,
        base_url: str,
        headers: dict[str, str],
        tag: str,
        timeout_ms: int = CLASH_DELAY_TIMEOUT_MS,
) -> bool:
    if not tag:
        return False
    encoded_tag = quote(tag, safe="")
    try:
        resp = client.get(
            f"{base_url}/proxies/{encoded_tag}/delay",
            params={"timeout": str(timeout_ms), "url": DELAY_PROBE_URL},
            headers=headers,
            timeout=(timeout_ms / 1000.0) + 2.0,
        )
        if resp.status_code != 200:
            return False
        data = resp.json() or {}
        return int(data.get("delay") or 0) > 0
    except Exception:
        return False


def _clash_probe_geo_out(
        client: httpx.Client,
        base_url: str,
        headers: dict[str, str],
        proxies_map: dict[str, Any],
) -> tuple[bool, str]:
    """Probe ONLY the currently active node in geo-out; fall back to group probe if that node died."""
    geo_group = proxies_map.get("geo-out")
    if not isinstance(geo_group, dict):
        return False, ""
    now_tag = str(geo_group.get("now") or "").strip()
    if now_tag and _clash_probe_delay(client, base_url, headers, now_tag):
        return True, now_tag
    if _clash_probe_delay(client, base_url, headers, "geo-out"):
        refreshed = _clash_get_proxies(client, base_url, headers) or proxies_map
        refreshed_group = refreshed.get("geo-out") if isinstance(refreshed.get("geo-out"), dict) else {}
        return True, str(refreshed_group.get("now") or now_tag)
    return False, now_tag


def _clash_select(
        client: httpx.Client,
        base_url: str,
        headers: dict[str, str],
        selector_tag: str,
        target_tag: str,
) -> bool:
    encoded = quote(selector_tag, safe="")
    try:
        resp = client.put(
            f"{base_url}/proxies/{encoded}",
            json={"name": target_tag},
            headers=headers,
            timeout=3.0,
        )
        return resp.status_code in (200, 204)
    except Exception:
        return False


def _sleep_interruptible(seconds: float) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while _running and time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        time.sleep(min(1.0, max(0.05, remaining)))


def _resolve_combo_mode(state: dict[str, Any]) -> str:
    mode = str(state.get("active_tunnel") or "")
    modules = list(state.get("enabled_modules") or [])
    if mode not in COMBO_TUNNEL_MODES:
        return ""
    if "warp" not in modules or "geo" not in modules:
        return ""
    if not WARP_CONFIG_FILE.exists() or not GEO_OUTBOUNDS_FILE.exists():
        return ""
    return mode


def main() -> int:
    global _running
    logger = _setup_watchdog_logger()

    existing_pid = read_watchdog_pid()
    if existing_pid and existing_pid != os.getpid() and is_watchdog_pid_alive(existing_pid):
        logger.info("Another tunnel_watchdog instance is already running (PID=%d); exiting.", existing_pid)
        return 0

    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)
    _write_own_pid()
    logger.info("Tunnel watchdog started (PID=%d)", os.getpid())

    last_mode = ""
    api_was_down = True
    primary_fail_count = 0
    primary_ok_count = 0
    next_primary_check = 0.0
    next_reserve_check = 0.0
    last_usque_restart = 0.0

    warp_alive: bool | None = None
    geo_alive: bool | None = None
    geo_active_node = ""
    last_switch_reason = ""
    last_switch_at = 0.0

    try:
        with httpx.Client(trust_env=False) as client:
            while _running:
                state = load_state()
                mode = _resolve_combo_mode(state)
                if not mode:
                    logger.info("Active tunnel is no longer a combo mode; watchdog exiting.")
                    break

                if mode != last_mode:
                    logger.info("Watchdog tracking combo mode: %s", mode)
                    last_mode = mode
                    primary_fail_count = 0
                    primary_ok_count = 0
                    next_primary_check = 0.0
                    next_reserve_check = 0.0
                    warp_alive = None
                    geo_alive = None
                    geo_active_node = ""

                primary_tag = "warp-out" if mode == "warp_geo" else "geo-out"
                backup_tag = "geo-out" if mode == "warp_geo" else "warp-out"

                base_url = _clash_base_url(state)
                headers = _clash_headers(state)

                if not _is_own_usque_running():
                    now_mono = time.monotonic()
                    if (now_mono - last_usque_restart) >= USQUE_RESTART_COOLDOWN_SEC:
                        last_usque_restart = now_mono
                        _try_restart_usque(state, logger)

                proxies_map = _clash_get_proxies(client, base_url, headers)
                if proxies_map is None:
                    if not api_was_down:
                        logger.warning("Clash API unreachable (%s); waiting for sing-box reload...", base_url)
                    api_was_down = True
                    _sleep_interruptible(API_RETRY_SLEEP_SEC)
                    continue

                if api_was_down:
                    api_was_down = False
                    logger.info("Clash API connected (%s); running fresh health checks.", base_url)
                    next_primary_check = 0.0
                    next_reserve_check = 0.0

                tunnel_group = proxies_map.get("tunnel-out")
                ai_group = proxies_map.get("ai-out")
                if not isinstance(tunnel_group, dict) or not isinstance(ai_group, dict):
                    _sleep_interruptible(API_RETRY_SLEEP_SEC)
                    continue

                cur_tunnel = str(tunnel_group.get("now") or primary_tag)
                cur_ai = str(ai_group.get("now") or "geo-out")
                geo_group = proxies_map.get("geo-out")
                if isinstance(geo_group, dict):
                    geo_active_node = str(geo_group.get("now") or geo_active_node)

                now_mono = time.monotonic()
                status_dirty = False

                def _switch(selector: str, target: str, reason: str) -> bool:
                    nonlocal cur_tunnel, cur_ai, last_switch_reason, last_switch_at, status_dirty
                    if _clash_select(client, base_url, headers, selector, target):
                        logger.warning("Switched %s -> %s (%s)", selector, target, reason)
                        if selector == "tunnel-out":
                            cur_tunnel = target
                        elif selector == "ai-out":
                            cur_ai = target
                        last_switch_reason = reason
                        last_switch_at = time.time()
                        status_dirty = True
                        return True
                    logger.error("Failed to switch %s -> %s (%s)", selector, target, reason)
                    return False

                # 1) Primary channel health check (60s normal, 10s quick confirm on 1st failure)
                if now_mono >= next_primary_check:
                    if primary_tag == "warp-out":
                        p_ok = _clash_probe_delay(client, base_url, headers, "warp-out")
                        warp_alive = p_ok
                    else:
                        p_ok, g_node = _clash_probe_geo_out(client, base_url, headers, proxies_map)
                        geo_alive = p_ok
                        if g_node:
                            geo_active_node = g_node
                    status_dirty = True

                    if p_ok:
                        primary_fail_count = 0
                        if cur_tunnel != primary_tag:
                            primary_ok_count += 1
                            logger.info(
                                "Primary %s recovered check %d/%d",
                                primary_tag, primary_ok_count, RECOVERY_SUCCESS_THRESHOLD,
                            )
                            if primary_ok_count >= RECOVERY_SUCCESS_THRESHOLD:
                                _switch("tunnel-out", primary_tag, f"приоритетный {primary_tag} восстановился")
                                primary_ok_count = 0
                        else:
                            primary_ok_count = 0

                        if mode == "geo_warp" and cur_ai != "geo-out":
                            _switch("ai-out", "geo-out", "Подписка снова доступна для AI/геоблока")

                        next_primary_check = time.monotonic() + PRIMARY_CHECK_INTERVAL_SEC
                    else:
                        primary_ok_count = 0
                        primary_fail_count += 1
                        logger.warning(
                            "Primary %s probe failed (%d/%d)",
                            primary_tag, primary_fail_count, FAIL_THRESHOLD,
                        )
                        if primary_fail_count < FAIL_THRESHOLD:
                            next_primary_check = time.monotonic() + FAIL_RETRY_SEC
                        else:
                            # Immediately probe backup channel without waiting for the 1-hour reserve timer
                            if backup_tag == "geo-out":
                                b_ok, g_node = _clash_probe_geo_out(client, base_url, headers, proxies_map)
                                geo_alive = b_ok
                                if g_node:
                                    geo_active_node = g_node
                                next_reserve_check = time.monotonic() + RESERVE_GEO_CHECK_INTERVAL_SEC
                            else:
                                b_ok = _clash_probe_delay(client, base_url, headers, "warp-out")
                                warp_alive = b_ok
                                next_reserve_check = time.monotonic() + RESERVE_WARP_CHECK_INTERVAL_SEC

                            if b_ok:
                                if cur_tunnel != backup_tag:
                                    _switch(
                                        "tunnel-out",
                                        backup_tag,
                                        f"{primary_tag} недоступен — переход на резерв {backup_tag}",
                                    )
                                if mode == "warp_geo" and cur_ai != "geo-out":
                                    _switch("ai-out", "geo-out", "Подписка жива для AI/геоблока")
                                elif mode == "geo_warp" and cur_ai != "warp-out":
                                    _switch("ai-out", "warp-out",
                                            "Подписка недоступна — AI/геоблок временно через WARP")
                            else:
                                logger.warning("Both %s and %s are currently unreachable.", primary_tag, backup_tag)

                            next_primary_check = time.monotonic() + PRIMARY_CHECK_INTERVAL_SEC

                # 2) Hourly reserve check (does NOT spam metered subscription)
                now_mono = time.monotonic()
                if now_mono >= next_reserve_check:
                    if mode == "warp_geo":
                        g_ok, g_node = _clash_probe_geo_out(client, base_url, headers, proxies_map)
                        geo_alive = g_ok
                        if g_node:
                            geo_active_node = g_node
                        status_dirty = True
                        if g_ok and cur_ai != "geo-out":
                            _switch("ai-out", "geo-out", "Подписка снова доступна для AI/геоблока")
                        elif (not g_ok) and cur_ai != "warp-out" and warp_alive is not False:
                            _switch("ai-out", "warp-out", "Подписка недоступна — AI/геоблок временно через WARP")
                        next_reserve_check = time.monotonic() + RESERVE_GEO_CHECK_INTERVAL_SEC
                    else:
                        w_ok = _clash_probe_delay(client, base_url, headers, "warp-out")
                        warp_alive = w_ok
                        status_dirty = True
                        next_reserve_check = time.monotonic() + RESERVE_WARP_CHECK_INTERVAL_SEC

                if status_dirty:
                    _write_tunnel_status_atomic({
                        "mode": mode,
                        "tunnel_out": cur_tunnel,
                        "ai_out": cur_ai,
                        "warp_alive": warp_alive,
                        "geo_alive": geo_alive,
                        "geo_active_node": geo_active_node,
                        "last_switch_reason": last_switch_reason,
                        "last_switch_at": last_switch_at,
                        "updated_at": time.time(),
                    })

                now_mono = time.monotonic()
                wait_sec = min(next_primary_check - now_mono, next_reserve_check - now_mono)
                _sleep_interruptible(max(1.0, min(wait_sec, PRIMARY_CHECK_INTERVAL_SEC)))
    except Exception as exc:
        logger.exception("Unhandled error in tunnel_watchdog: %s", exc)
        return 1
    finally:
        _cleanup_own_pid()
        logger.info("Tunnel watchdog stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
