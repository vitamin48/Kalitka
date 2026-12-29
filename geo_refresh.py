from __future__ import annotations

import logging
import os
import sys
import time
from logging.handlers import RotatingFileHandler

import httpx
import psutil

from bench.geo_picker import run_geo_picker
from config.settings import (
    APP_DIR,
    COMBO_TUNNEL_MODES,
    GEO_LOCK_FILE,
    GEO_LOG_FILE,
    GEO_OUTBOUNDS_FILE,
    SINGBOX_EXE,
    ensure_app_dirs,
    load_state,
)
from core.orchestrator import get_active_tunnel, get_combine_status, restart_singbox_only
from core.updater import download_geo_rulesets, download_ru_rulesets, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config

HOURLY_REFRESH_SEC = 3600.0
FAILURE_BACKOFF_SEC = 900.0  # 15 min backoff after a failed refresh attempt
STALE_LOCK_SEC = 900.0
MIN_SINGBOX_UPTIME_SEC = 45.0
_LAST_FAIL_FILE = APP_DIR / "geo_last_fail.ts"
_GEO_CAPABLE_TUNNELS = ("geo", *COMBO_TUNNEL_MODES)


def _setup_geo_logger() -> logging.Logger:
    ensure_app_dirs()
    logger = logging.getLogger("kalitka.geo_refresh")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(GEO_LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s", "%Y-%m-%d %H:%M:%S"))
        logger.addHandler(handler)
    return logger


def _acquire_lock() -> bool:
    ensure_app_dirs()
    if GEO_LOCK_FILE.exists():
        try:
            age = time.time() - GEO_LOCK_FILE.stat().st_mtime
            if age < STALE_LOCK_SEC:
                return False
        except OSError:
            pass
    try:
        GEO_LOCK_FILE.write_text(str(os.getpid()), encoding="ascii")
        return True
    except OSError:
        return False


def _release_lock() -> None:
    try:
        GEO_LOCK_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def _is_in_failure_backoff() -> bool:
    if not _LAST_FAIL_FILE.exists():
        return False
    try:
        last_fail = float(_LAST_FAIL_FILE.read_text(encoding="ascii").strip())
        return (time.time() - last_fail) < FAILURE_BACKOFF_SEC
    except (OSError, ValueError):
        return False


def _mark_failure() -> None:
    try:
        _LAST_FAIL_FILE.write_text(f"{time.time():.3f}", encoding="ascii")
    except OSError:
        pass


def _clear_failure() -> None:
    try:
        _LAST_FAIL_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def get_geo_clash_alive_status(state: dict) -> tuple[bool, int, int]:
    """
    Query sing-box local Clash API for geo-out health.
    Returns (api_reachable, alive_count, tested_count).
    """
    port = int(state.get("geo_clash_api_port") or 9090)
    secret = str(state.get("geo_clash_api_secret") or "").strip()
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    try:
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            resp = client.get(f"http://127.0.0.1:{port}/proxies", headers=headers)
            if resp.status_code != 200:
                return False, 0, 0
            proxies = (resp.json() or {}).get("proxies") or {}
            group = proxies.get("geo-out") or {}
            members = list(group.get("all") or [])
            alive = 0
            tested = 0
            for tag in members:
                info = proxies.get(tag) or {}
                hist = info.get("history") or []
                if hist:
                    tested += 1
                    try:
                        if int(hist[-1].get("delay") or 0) > 0:
                            alive += 1
                    except (TypeError, ValueError):
                        pass
            return True, alive, tested
    except Exception:
        return False, 0, 0


def _get_singbox_uptime_sec(pids: list[int]) -> float:
    if not pids:
        return 0.0
    try:
        proc = psutil.Process(pids[0])
        return max(0.0, time.time() - proc.create_time())
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0.0


def main() -> int:
    force = "--force" in sys.argv[1:]
    logger = _setup_geo_logger()

    if not _acquire_lock():
        logger.info("Another geo_refresh instance is already running; exiting.")
        return 0

    try:
        state = load_state()
        modules = [m for m in (state.get("enabled_modules") or []) if m != "discord"]
        if "geo" not in modules:
            return 0
        active_tunnel = get_active_tunnel(state)
        if not force and active_tunnel not in _GEO_CAPABLE_TUNNELS:
            logger.info("Active tunnel '%s' does not use Subscription; skipping background refresh.", active_tunnel)
            return 0

        sub_url = str(state.get("geo_sub_url") or "").strip()
        manual = list(state.get("geo_manual_links") or [])
        if not sub_url and not manual:
            logger.info("No subscription URL or manual links configured; skipping.")
            return 0

        if not force and _is_in_failure_backoff():
            logger.info("Subscription refresh is in failure backoff (%ds); skipping this tick.",
                        int(FAILURE_BACKOFF_SEC))
            return 0

        sb_key = SINGBOX_EXE.name
        status = get_combine_status()
        sb_pids = status.get(sb_key) or []
        sb_uptime = _get_singbox_uptime_sec(sb_pids)

        last_updated = float(state.get("geo_last_updated") or 0.0)
        age_sec = time.time() - last_updated

        reason = ""
        if force:
            reason = "manual force"
        elif sb_pids and sb_uptime >= MIN_SINGBOX_UPTIME_SEC and GEO_OUTBOUNDS_FILE.exists():
            api_ok, alive, tested = get_geo_clash_alive_status(state)
            if api_ok and tested > 0 and alive == 0:
                reason = f"emergency (0 alive out of {tested} tested in geo-out)"

        if not reason and age_sec >= HOURLY_REFRESH_SEC:
            reason = f"scheduled hourly refresh (age={int(age_sec)}s)"

        if not reason:
            return 0

        is_combo = active_tunnel in COMBO_TUNNEL_MODES
        # Combo modes always use Smart Routing (Б) and require AI/geoblock node verification
        geo_mode = "smart" if is_combo else str(state.get("geo_mode") or "smart")
        check_ai = True if is_combo else (geo_mode in ("smart", "geo_only"))
        logger.info(
            "Starting subscription refresh (tunnel=%s, mode=%s, check_ai=%s): %s",
            active_tunnel or "geo", geo_mode, check_ai, reason,
        )

        if geo_mode in ("smart", "geo_only"):
            _, rs_warns = download_geo_rulesets(force=False, console=None)
            for w in rs_warns:
                logger.warning("geo ruleset warning: %s", w)
        if geo_mode == "smart":
            _, ru_warns = download_ru_rulesets(force=False, console=None)
            for w in ru_warns:
                logger.warning("ru ruleset warning: %s", w)
            _, rkn_warns = download_selected_rulesets(state.get("warp_geosites") or ["russia_inside"], force=False,
                                                      console=None)
            for w in rkn_warns:
                logger.warning("rkn ruleset warning: %s", w)

        ok, top, msg = run_geo_picker(
            sub_url=sub_url,
            manual_links=manual,
            console=None,
            save_on_success=True,
            check_geoblock=check_ai,
        )
        if not ok or not top:
            _mark_failure()
            logger.warning("Subscription refresh failed (%s); backoff %ds, keeping previous working config untouched.",
                           msg, int(FAILURE_BACKOFF_SEC))
            return 1

        _clear_failure()
        fresh_state = load_state()
        fresh_mods = [m for m in (fresh_state.get("enabled_modules") or []) if m != "discord"]
        if "geo" not in fresh_mods:
            logger.info("geo disabled while refresh was running; skipping reload.")
            return 0
        fresh_tunnel = get_active_tunnel(fresh_state)
        if not force and fresh_tunnel not in _GEO_CAPABLE_TUNNELS:
            logger.info(
                "Active tunnel switched away from Subscription ('%s') while refresh was running; skipping reload.",
                fresh_tunnel)
            return 0

        target_mode = fresh_tunnel if fresh_tunnel in _GEO_CAPABLE_TUNNELS else "geo"
        cfg_path = write_singbox_config(fresh_state, fresh_mods, tunnel_mode=target_mode)
        v_ok, v_msg = validate_singbox_config(cfg_path)
        if not v_ok:
            _mark_failure()
            logger.error("Generated sing-box config failed validation: %s", v_msg)
            return 1

        if get_combine_status().get(sb_key):
            r_ok, r_msg = restart_singbox_only(fresh_mods, tunnel_mode=target_mode)
            logger.info("sing-box reload result (%s): ok=%s msg=%s", target_mode, r_ok, r_msg)
        else:
            logger.info("sing-box is not currently running; config updated for next start.")
        return 0
    except Exception as exc:
        _mark_failure()
        logger.exception("Unhandled error in geo_refresh: %s", exc)
        return 1
    finally:
        _release_lock()


if __name__ == "__main__":
    raise SystemExit(main())
