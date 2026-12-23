from __future__ import annotations

import json
import logging
import os
import platform
import re
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Sequence

import psutil

from config.settings import (
    BLOCKCHECK_LOG_FILE,
    GEO_LOG_FILE,
    MAIN_LOG_FILE,
    SINGBOX_CONFIG_FILE,
    SINGBOX_LOG_FILE,
    TG_PROXY_LOG_FILE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    WINWS2_DEBUG_LOG,
    load_state,
)
from core.dns_helper import diagnose_youtube_dns
from core.orchestrator import get_combine_status, is_adapter_up, is_autostart_installed, is_geo_updater_installed
from core.process_guard import check_competitors, get_active_foreign_tun_adapters
from core.security_check import get_security_status
from core.shortcut import get_desktop_dir, has_all_shortcuts

logger = logging.getLogger(__name__)

MAX_TOTAL_RAW_BYTES = 20 * 1024 * 1024  # 20 MB uncompressed cap
TG_CLIENT_PROCESS_NAMES = {"telegram.exe", "ayugram.exe", "unigram.exe"}

_GENERIC_USER_WORDS = {
    "user",
    "admin",
    "administrator",
    "guest",
    "home",
    "main",
    "test",
    "name",
    "root",
    "info",
    "warn",
    "error",
    "debug",
    "host",
    "port",
    "time",
    "data",
    "true",
    "false",
    "none",
    "null",
    "windows",
    "system",
    "local",
    "default",
    "desktop",
    "laptop",
    "owner",
}

LOG_FILES: list[tuple[str, Path]] = [
    ("logs/kalitka.log", MAIN_LOG_FILE),
    ("logs/singbox.log", SINGBOX_LOG_FILE),
    ("logs/usque.log", USQUE_LOG_FILE),
    ("logs/tg_proxy.log", TG_PROXY_LOG_FILE),
    ("logs/geo_updater.log", GEO_LOG_FILE),
    ("logs/winws2_debug.log", WINWS2_DEBUG_LOG),
    ("logs/blockcheck2.log", BLOCKCHECK_LOG_FILE),
]


def is_telegram_running() -> bool:
    for proc in psutil.process_iter(["name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in TG_CLIENT_PROCESS_NAMES:
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return False


def _redact_172_private(match: re.Match[str]) -> str:
    ip = match.group(0)
    # Preserve sing-box TUN diagnostic subnet (172.19.0.0/30)
    if ip.startswith("172.19.0."):
        try:
            last = int(ip.rsplit(".", 1)[1])
            if 0 <= last <= 3:
                return ip
        except ValueError:
            pass
    return "<LAN_IP>"


def sanitize_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact Windows username, computer name, external/LAN IPs, proxy URIs, and secrets."""
    out = text

    for secret in extra_secrets:
        if secret and len(secret) >= 8:
            out = out.replace(secret, "<REDACTED>")

    # Redact any raw proxy URIs that could contain personal credentials
    out = re.sub(
        r"(?i)\b(?:vless|trojan|ss|vmess|hysteria2|hy2|tuic)://[^\s\"'<>]+",
        "<REDACTED_PROXY_URI>",
        out,
    )

    # Redact Windows user directory name in standard and Cygwin paths
    out = re.sub(r"(?i)([a-z]:[\\/]+Users[\\/]+)([^\\/:\r\n\"'<>|]+)", r"\1<USER>", out)
    out = re.sub(r"(?i)(/cygdrive/[a-z]/Users/)([^/\r\n\"'<>|]+)", r"\1<USER>", out)

    # Redact explicit env username if present inside path/user fields
    env_user = (os.environ.get("USERNAME") or "").strip()
    if len(env_user) >= 3:
        out = re.sub(rf"(?i)(Users[\\/]+){re.escape(env_user)}", r"\1<USER>", out)
        if len(env_user) >= 4 and env_user.lower() not in _GENERIC_USER_WORDS:
            out = re.sub(rf"(?i)(?<!\w){re.escape(env_user)}(?!\w)", "<USER>", out)

    # Redact computer name if distinctive enough
    env_pc = (os.environ.get("COMPUTERNAME") or "").strip()
    if len(env_pc) >= 4 and env_pc.lower() not in _GENERIC_USER_WORDS:
        out = re.sub(rf"(?i)(?<!\w){re.escape(env_pc)}(?!\w)", "<HOST>", out)

    # Redact public IP inside googlevideo / signed query parameters
    out = re.sub(r"([?&]ip=)(?:\d{1,3}\.){3}\d{1,3}", r"\1<PUBLIC_IP>", out)
    out = re.sub(r"([?&]ip=)[0-9a-fA-F:]{4,}", r"\1<PUBLIC_IP>", out)

    # Redact Telegram MTProto secrets in URLs, CLI flags, and logs
    out = re.sub(r"(secret=)[0-9a-fA-F]{16,}", r"\1<REDACTED>", out)
    out = re.sub(r"(?i)(--secret(?:=|\s+))[0-9a-fA-F]{16,}", r"\1<REDACTED>", out)
    out = re.sub(r"(?i)(Secret:\s*)[0-9a-fA-F]{16,}", r"\1<REDACTED>", out)

    # Redact home/corporate LAN IPv4 addresses while preserving diagnostic IPs (127.0.0.1, 172.19.0.x, 198.18.x, etc.)
    out = re.sub(r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "<LAN_IP>", out)
    out = re.sub(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "<LAN_IP>", out)
    out = re.sub(r"\b172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b", _redact_172_private, out)
    return out


def _sanitize_singbox_config_json(raw_text: str) -> str:
    """Redact personal proxy credentials, server hosts, and Clash API secret from singbox_config.json."""
    try:
        data = json.loads(raw_text)
    except Exception:
        return "<unparseable singbox_config.json omitted for safety>"

    if not isinstance(data, dict):
        return "<omitted>"

    exp = data.get("experimental")
    if isinstance(exp, dict):
        clash = exp.get("clash_api")
        if isinstance(clash, dict) and clash.get("secret"):
            clash["secret"] = "<REDACTED>"

    outbounds = data.get("outbounds")
    if isinstance(outbounds, list):
        for ob in outbounds:
            if not isinstance(ob, dict):
                continue
            tag = str(ob.get("tag") or "")
            if tag in ("direct", "warp-out", "geo-out"):
                continue
            for key in ("server", "uuid", "password"):
                if ob.get(key):
                    ob[key] = "<REDACTED>"
            tls = ob.get("tls")
            if isinstance(tls, dict):
                reality = tls.get("reality")
                if isinstance(reality, dict):
                    for key in ("public_key", "short_id"):
                        if reality.get(key):
                            reality[key] = "<REDACTED>"
                if tls.get("server_name"):
                    tls["server_name"] = "<REDACTED>"
            obfs = ob.get("obfs")
            if isinstance(obfs, dict) and obfs.get("password"):
                obfs["password"] = "<REDACTED>"
            tr = ob.get("transport")
            if isinstance(tr, dict):
                if tr.get("host"):
                    tr["host"] = "<REDACTED>"
                if tr.get("path"):
                    tr["path"] = "<REDACTED>"
                if isinstance(tr.get("headers"), dict) and tr["headers"].get("Host"):
                    tr["headers"]["Host"] = "<REDACTED>"

    return json.dumps(data, ensure_ascii=False, indent=2)


def _read_tail_bytes(path: Path, max_bytes: int) -> bytes:
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_bytes()
    with path.open("rb") as f:
        f.seek(max(0, size - max_bytes))
        chunk = f.read(max_bytes)
    # Trim first potentially broken UTF-8/line fragment
    nl = chunk.find(b"\n")
    header = f"--- [TRUNCATED: kept last {len(chunk)} of {size} bytes] ---\n".encode("utf-8")
    return header + (chunk[nl + 1:] if nl != -1 else chunk)


def _allocate_log_budgets(existing_logs: list[tuple[str, Path]], total_budget: int) -> dict[str, int]:
    """Fairly split remaining raw-byte budget so one huge log does not starve the others."""
    sizes = {arc_name: path.stat().st_size for arc_name, path in existing_logs}
    if sum(sizes.values()) <= total_budget:
        return sizes

    budgets: dict[str, int] = {}
    remaining = total_budget
    undecided = list(sizes.keys())

    while undecided:
        share = max(1, remaining // len(undecided))
        small = [k for k in undecided if sizes[k] <= share]
        if not small:
            for k in undecided:
                budgets[k] = share
            break
        for k in small:
            budgets[k] = sizes[k]
            remaining -= sizes[k]
            undecided.remove(k)
    return budgets


def _get_net_adapters_summary() -> str:
    try:
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,LinkSpeed | Format-Table -AutoSize | Out-String -Width 160",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        return res.stdout.strip() if res.returncode == 0 else "<unavailable>"
    except Exception:
        return "<unavailable>"


def _build_summary_text(state: dict) -> str:
    sec = get_security_status()
    comp = check_competitors(own_winws2_running=bool(get_combine_status().get("winws2.exe")), check_tuns=True)
    diag = diagnose_youtube_dns("www.youtube.com")
    combine_status = get_combine_status()
    foreign_tuns = get_active_foreign_tun_adapters()

    lines = [
        f"Kalitka Diagnostic Report ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
        "=" * 64,
        f"OS                : {platform.system()} {platform.release()} ({platform.version()})",
        f"Python            : {sys.version.split()[0]}",
        f"Enabled modules   : {state.get('enabled_modules')}",
        f"Autostart task    : {is_autostart_installed()}",
        f"Geo updater task  : {is_geo_updater_installed()}",
        f"Geo nodes (ok/tot): {state.get('geo_last_ok_count')} / {state.get('geo_last_total_count')}",
        f"Shortcuts (all)   : {has_all_shortcuts()}",
        f"WARP config exists: {WARP_CONFIG_FILE.exists()} (NOT included in zip)",
        f"Smart App Control : {sec.sac_label}",
        f"Defender          : enabled={sec.defender_enabled}, realtime={sec.defender_realtime}, excluded={sec.app_dir_excluded}",
        f"kalitka-tun Up    : {is_adapter_up('kalitka-tun')}",
        f"Foreign TUNs      : {foreign_tuns}",
        f"Telegram running  : {is_telegram_running()}",
        f"Running processes : {combine_status}",
        f"Competing DPI     : processes={comp.processes}, services={comp.services}, windivert_busy={comp.windivert_busy_by_other}",
        f"VPN processes     : {comp.vpn_processes}",
        f"YouTube strategy  : {state.get('selected_strategy_name')} ({state.get('last_speed_mbps')} Mbps)",
        f"WARP SNI / top3   : sni={state.get('warp_sni')}, h2={state.get('warp_http2')}, speed={state.get('warp_speed_mbps')}, top3={state.get('warp_top_snis')}",
        f"WARP geosites     : {state.get('warp_geosites')}",
        f"DNS www.youtube.com: ok={diag.ok}, spoofed={diag.is_spoofed}, system={diag.system_ips}, doh={diag.doh_ips}, err={diag.error}",
        "",
        "Network Adapters:",
        _get_net_adapters_summary(),
    ]
    return "\n".join(lines) + "\n"


def build_diagnostic_report() -> tuple[bool, Path | None, str]:
    """
    Create a sanitized ZIP diagnostic report on Desktop (<= 20 MB uncompressed before zipping).
    Never includes warp_config.json private key, geo subscription URL, or proxy node credentials.
    """
    state = load_state()
    extra_secrets: list[str] = []
    for key in ("tg_secret", "geo_clash_api_secret", "geo_sub_url"):
        val = str(state.get(key) or "").strip()
        if val:
            extra_secrets.append(val)
    for lnk in (state.get("geo_manual_links") or []):
        s = str(lnk).strip()
        if s:
            extra_secrets.append(s)

    # Prepare sanitized small metadata files first
    sanitized_state = dict(state)
    for key in ("tg_secret", "geo_clash_api_secret", "geo_sub_url"):
        if sanitized_state.get(key):
            sanitized_state[key] = "<REDACTED>"
    if sanitized_state.get("geo_manual_links"):
        sanitized_state["geo_manual_links"] = [f"<REDACTED:{len(sanitized_state['geo_manual_links'])}>"]

    static_entries: list[tuple[str, bytes]] = [
        ("summary.txt", sanitize_text(_build_summary_text(state), extra_secrets).encode("utf-8")),
        ("state_sanitized.json",
         sanitize_text(json.dumps(sanitized_state, ensure_ascii=False, indent=2), extra_secrets).encode("utf-8")),
    ]

    if SINGBOX_CONFIG_FILE.exists():
        try:
            sb_raw = SINGBOX_CONFIG_FILE.read_text(encoding="utf-8", errors="replace")
            sb_clean = _sanitize_singbox_config_json(sb_raw)
            static_entries.append(("singbox_config.json", sanitize_text(sb_clean, extra_secrets).encode("utf-8")))
        except Exception as exc:
            logger.debug("Failed to read singbox_config.json for report: %s", exc)

    used_bytes = sum(len(data) for _, data in static_entries)
    remaining_budget = max(0, MAX_TOTAL_RAW_BYTES - used_bytes)

    existing_logs = [(arc, p) for arc, p in LOG_FILES if p.exists() and p.is_file()]
    budgets = _allocate_log_budgets(existing_logs, remaining_budget)

    desktop = get_desktop_dir()
    desktop.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    zip_path = desktop / f"kalitka-report-{stamp}.zip"

    total_raw_written = 0
    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for arc_name, data in static_entries:
                zf.writestr(arc_name, data)
                total_raw_written += len(data)

            for arc_name, path in existing_logs:
                budget = budgets.get(arc_name, 0)
                if budget <= 0:
                    continue
                raw_chunk = _read_tail_bytes(path, budget)
                decoded = raw_chunk.decode("utf-8", errors="replace")
                cleaned = sanitize_text(decoded, extra_secrets).encode("utf-8")
                zf.writestr(arc_name, cleaned)
                total_raw_written += len(raw_chunk)

        zip_size_mb = zip_path.stat().st_size / (1024 * 1024)
        raw_mb = total_raw_written / (1024 * 1024)
        logger.info("Created sanitized diagnostic report: %s (raw=%.2f MB, zip=%.2f MB)", zip_path, raw_mb, zip_size_mb)

        try:
            # Pass raw command string so list2cmdline does not escape quotes around paths with spaces
            subprocess.Popen(f'explorer.exe /select,"{zip_path}"')
        except Exception:
            pass

        return True, zip_path, f"Отчёт создан ({raw_mb:.2f} МБ логов → {zip_size_mb:.2f} МБ .zip): {zip_path}"
    except Exception as exc:
        logger.exception("Failed to build diagnostic report: %s", exc)
        return False, None, f"Ошибка создания отчёта: {exc}"
