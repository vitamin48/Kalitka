from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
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
    WATCHDOG_LOG_FILE,
    WINWS2_DEBUG_LOG,
    load_state,
)
from core.dns_helper import diagnose_youtube_dns
from core.orchestrator import get_combine_status, is_adapter_up, is_autostart_installed, is_geo_updater_installed
from core.platform_utils import IS_LINUX, IS_WINDOWS, get_real_user, has_linux_gui, open_url_in_user_session
from core.process_guard import check_competitors, get_active_foreign_tun_adapters
from core.security_check import get_security_status
from core.shortcut import get_desktop_dir, has_all_shortcuts
from tunnel_watchdog import is_watchdog_running, read_tunnel_status

logger = logging.getLogger(__name__)

MAX_TOTAL_RAW_BYTES = 20 * 1024 * 1024  # 20 MB uncompressed cap
DIGEST_MAX_PATTERNS_PER_FILE = 25
DIGEST_TAIL_LINES = 15
DIGEST_KEY_TAIL_LOGS = {
    "logs/kalitka.log",
    "logs/singbox.log",
    "logs/usque.log",
    "logs/watchdog.log",
    "logs/tg_proxy.log",
}
TG_CLIENT_PROCESS_NAMES = {
    "telegram.exe",
    "ayugram.exe",
    "unigram.exe",
    "telegram",
    "telegram-desktop",
    "ayugram-desktop",
    "ayugram",
    "unigram",
    "kotatogram-desktop",
}

_ISO_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})")
_SINGBOX_TS_RE = re.compile(r"^([+-]\d{2})(\d{2})\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_STD_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_SLASH_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")

_LEADING_TS_STRIP_RE = re.compile(
    r"^(?:"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\s*"
    r"|[+-]\d{4}\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\s*"
    r"|\d{4}[-/]\d{2}[-/]\d{2} \d{2}:\d{2}:\d{2}(?:\s+[A-Z]{2,5})?\s*"
    r")"
)
_DIGEST_ISSUE_RE = re.compile(
    r"(?i)\b(?:ERROR|FATAL|CRITICAL|WARN(?:ING)?|Traceback|Exception|FAIL(?:ED)?|"
    r"i/o timeout|timed?\s*out|unreachable|refused|reset|WinError|errno|rc\s*=)"
)
_SINGBOX_CONN_ID_RE = re.compile(r"\[\d+\s+\d+(?:\.\d+)?(?:ms|s|m)\]")
_LOOPBACK_EPHEMERAL_RE = re.compile(r"(127\.0\.0\.1:)(\d{4,5})\b")
_PID_NUM_RE = re.compile(r"\b(PID[=:\s]+)\d+\b", re.IGNORECASE)
_DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?(ms|s)\b")
_KEEP_PORTS = {"1080", "1443", "9090"}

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
    "linux",
    "ubuntu",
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
    ("logs/watchdog.log", WATCHDOG_LOG_FILE),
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
    """Redact OS username, computer name, external/LAN IPs, proxy URIs, and secrets."""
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

    # Redact Windows & Linux home directory names
    out = re.sub(r"(?i)([a-z]:[\\/]+Users[\\/]+)([^\\/:\r\n\"'<>|]+)", r"\1<USER>", out)
    out = re.sub(r"(?i)(/cygdrive/[a-z]/Users/)([^/\r\n\"'<>|]+)", r"\1<USER>", out)
    out = re.sub(r"(/home/)([^/\r\n\"'<>|:]+)", r"\1<USER>", out)

    # Redact explicit env / sudo username if present
    for candidate_user in {
        (os.environ.get("USERNAME") or "").strip(),
        (os.environ.get("SUDO_USER") or "").strip(),
        get_real_user(),
    }:
        if len(candidate_user) >= 3:
            out = re.sub(rf"(?i)(Users[\\/]+){re.escape(candidate_user)}", r"\1<USER>", out)
            out = re.sub(rf"(/home/){re.escape(candidate_user)}", r"\1<USER>", out)
            if len(candidate_user) >= 4 and candidate_user.lower() not in _GENERIC_USER_WORDS:
                out = re.sub(rf"(?i)(?<!\w){re.escape(candidate_user)}(?!\w)", "<USER>", out)

    # Redact computer/host name if distinctive enough
    for candidate_host in {
        (os.environ.get("COMPUTERNAME") or "").strip(),
        (socket.gethostname() or "").strip(),
    }:
        if len(candidate_host) >= 4 and candidate_host.lower() not in _GENERIC_USER_WORDS:
            out = re.sub(rf"(?i)(?<!\w){re.escape(candidate_host)}(?!\w)", "<HOST>", out)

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
            if tag in ("direct", "warp-out", "geo-out", "tunnel-out", "ai-out"):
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
                if isinstance(tr.get("headers"), dict):
                    for hk in list(tr["headers"].keys()):
                        if hk.lower() == "host":
                            tr["headers"][hk] = "<REDACTED>"

    return json.dumps(data, ensure_ascii=False, indent=2)


def _parse_log_line_utc(line: str, local_tz: timezone) -> datetime | None:
    """Parse timestamps from Kalitka, sing-box, usque, watchdog, and tg-ws-proxy logs into UTC datetime."""
    m = _ISO_TS_RE.match(line)
    if m:
        dt_part, tz_part = m.group(1), m.group(2)
        if tz_part == "Z":
            tz_part = "+00:00"
        elif len(tz_part) == 5 and ":" not in tz_part:
            tz_part = f"{tz_part[:3]}:{tz_part[3:]}"
        try:
            return datetime.fromisoformat(f"{dt_part}{tz_part}").astimezone(timezone.utc)
        except ValueError:
            return None

    m = _SINGBOX_TS_RE.match(line)
    if m:
        off_h, off_m, dt_part = m.group(1), m.group(2), m.group(3)
        sign = 1 if off_h.startswith("+") else -1
        tz = timezone(timedelta(hours=sign * int(off_h[1:]), minutes=sign * int(off_m)))
        try:
            return datetime.strptime(dt_part, "%Y-%m-%d %H:%M:%S").replace(tzinfo=tz).astimezone(timezone.utc)
        except ValueError:
            return None

    m = _STD_TS_RE.match(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=local_tz).astimezone(timezone.utc)
        except ValueError:
            return None

    m = _SLASH_TS_RE.match(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=local_tz).astimezone(timezone.utc)
        except ValueError:
            return None

    return None


def _read_tail_bytes(path: Path, max_bytes: int) -> bytes:
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_bytes()
    with path.open("rb") as f:
        f.seek(max(0, size - max_bytes))
        chunk = f.read(max_bytes)
    nl = chunk.find(b"\n")
    header = f"--- [TRUNCATED: kept last {len(chunk)} of {size} bytes] ---\n".encode("utf-8")
    return header + (chunk[nl + 1:] if nl != -1 else chunk)


def _trim_utf8_tail(data: bytes, max_bytes: int, note: str = "") -> bytes:
    if len(data) <= max_bytes:
        return data
    chunk = data[len(data) - max_bytes:]
    nl = chunk.find(b"\n")
    prefix = (note or f"--- [TRUNCATED: kept last {max_bytes} of {len(data)} bytes] ---\n").encode("utf-8")
    return prefix + (chunk[nl + 1:] if nl != -1 else chunk)


def _filter_log_since(path: Path, cutoff_utc: datetime, hours: float, max_bytes: int) -> bytes:
    """Stream-filter log entries at or after cutoff_utc (keeps continuation/traceback lines)."""
    local_tz = datetime.now().astimezone().tzinfo or timezone.utc
    cutoff_local_str = cutoff_utc.astimezone(local_tz).strftime("%Y-%m-%d %H:%M:%S")
    hours_label = f"{hours:g}"

    saw_any_ts = False
    keep_current = False
    kept_lines: list[str] = []

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            dt = _parse_log_line_utc(line, local_tz)
            if dt is not None:
                saw_any_ts = True
                keep_current = dt >= cutoff_utc
            if keep_current:
                kept_lines.append(line)

    if not saw_any_ts:
        mtime_utc = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
        if mtime_utc < cutoff_utc:
            mtime_local = mtime_utc.astimezone(local_tz).strftime("%Y-%m-%d %H:%M:%S")
            return f"--- [NO ENTRIES IN LAST {hours_label}h (no timestamps; file last modified {mtime_local})] ---\n".encode(
                "utf-8")
        raw = _read_tail_bytes(path, max_bytes)
        header = f"--- [NO TIMESTAMPS IN FILE; included tail (modified within last {hours_label}h)] ---\n".encode(
            "utf-8")
        return header + raw

    if not kept_lines:
        return f"--- [NO ENTRIES IN LAST {hours_label}h (since {cutoff_local_str})] ---\n".encode("utf-8")

    header = f"--- [FILTERED: entries for last {hours_label}h (since {cutoff_local_str})] ---\n"
    return (header + "".join(kept_lines)).encode("utf-8")


def _extract_raw_timestamp(line: str) -> str:
    m = _LEADING_TS_STRIP_RE.match(line)
    if m:
        return m.group(0).strip()
    return ""


def _replace_ephemeral_port(match: re.Match[str]) -> str:
    prefix, port = match.group(1), match.group(2)
    return f"{prefix}{port}" if port in _KEEP_PORTS else f"{prefix}<PORT>"


def _normalize_digest_line(line: str) -> str:
    """Normalize volatile fields (timestamps, conn IDs, ephemeral ports, timings) for deduplication."""
    norm = _LEADING_TS_STRIP_RE.sub("", line).strip()
    norm = _SINGBOX_CONN_ID_RE.sub("[<CONN> <T>]", norm)
    norm = _LOOPBACK_EPHEMERAL_RE.sub(_replace_ephemeral_port, norm)
    norm = _PID_NUM_RE.sub(r"\1<N>", norm)
    norm = _DURATION_RE.sub(r"<N>\1", norm)
    if len(norm) > 260:
        norm = norm[:260] + "..."
    return norm


def _collect_log_digest_info(arc_name: str, cleaned_text: str, raw_file_size: int) -> dict[str, Any]:
    """Summarize one sanitized log into stats, deduplicated issues, and short tail."""
    lines = cleaned_text.splitlines()
    line_count = len(lines)
    first_ts = ""
    last_ts = ""
    issue_counts: dict[str, list[Any]] = {}  # key -> [count, first_ts, last_ts]
    total_issues = 0

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("--- ["):
            continue
        ts = _extract_raw_timestamp(stripped)
        if ts:
            if not first_ts:
                first_ts = ts
            last_ts = ts
        if _DIGEST_ISSUE_RE.search(stripped):
            total_issues += 1
            key = _normalize_digest_line(stripped)
            if not key:
                continue
            entry = issue_counts.get(key)
            if entry is None:
                issue_counts[key] = [1, ts, ts]
            else:
                entry[0] += 1
                if ts:
                    entry[2] = ts

    ranked = sorted(issue_counts.items(), key=lambda kv: (-kv[1][0], kv[1][1]))[:DIGEST_MAX_PATTERNS_PER_FILE]
    tail = [ln.rstrip() for ln in lines[-DIGEST_TAIL_LINES:] if ln.strip()] if arc_name in DIGEST_KEY_TAIL_LOGS else []

    return {
        "name": arc_name,
        "raw_bytes": raw_file_size,
        "included_bytes": len(cleaned_text.encode("utf-8")),
        "lines": line_count,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "total_issues": total_issues,
        "unique_issues": len(issue_counts),
        "top_issues": ranked,
        "tail": tail,
    }


def _format_errors_digest(window_label: str, infos: list[dict[str, Any]]) -> str:
    """Render a compact errors_digest.txt summarizing all sanitized logs in the archive."""
    out: list[str] = [
        f"Kalitka Errors Digest ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
        "=" * 72,
        f"Log window: {window_label}",
        "",
        "Files summary:",
    ]

    for info in infos:
        raw_kb = info["raw_bytes"] / 1024.0
        inc_kb = info["included_bytes"] / 1024.0
        period = f"{info['first_ts']} .. {info['last_ts']}" if info["first_ts"] else "-"
        out.append(
            f"  - {info['name']:<24} | file={raw_kb:8.1f} KB | in_zip={inc_kb:8.1f} KB | "
            f"lines={info['lines']:>6} | issues={info['total_issues']:>6} ({info['unique_issues']} uniq) | {period}"
        )

    for info in infos:
        if not info["top_issues"]:
            continue
        out.extend([
            "",
            f"=== {info['name']} — top issues ({info['total_issues']} total, {info['unique_issues']} unique) ===",
        ])
        for pattern, (count, f_ts, l_ts) in info["top_issues"]:
            ts_note = ""
            if f_ts and l_ts and f_ts != l_ts:
                ts_note = f" [{f_ts} .. {l_ts}]"
            elif f_ts:
                ts_note = f" [{f_ts}]"
            out.append(f"  [x{count}]{ts_note} {pattern}")

    for info in infos:
        if not info["tail"]:
            continue
        out.extend([
            "",
            f"=== {info['name']} — last {len(info['tail'])} lines ===",
        ])
        for ln in info["tail"]:
            out.append(f"  {ln[:300]}")

    return "\n".join(out) + "\n"


def _allocate_size_budgets(sizes: dict[str, int], total_budget: int) -> dict[str, int]:
    """Fairly split remaining raw-byte budget so one huge log does not starve the others."""
    if sum(sizes.values()) <= total_budget:
        return dict(sizes)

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
    if IS_LINUX:
        parts: list[str] = []
        for label, cmd in (
                ("ip -br addr", ["ip", "-br", "addr"]),
                ("ip route", ["ip", "route"]),
                ("nftables inet kalitka", ["nft", "list", "table", "inet", "kalitka"]),
                ("resolvectl status", ["resolvectl", "status"]),
                ("systemctl status", ["systemctl", "status", "kalitka.service", "kalitka-geo.timer", "--no-pager"]),
        ):
            if not shutil.which(cmd[0]):
                continue
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                out = (res.stdout or res.stderr).strip()
                if out:
                    parts.append(f"### {label}\n{out[:3000]}")
            except Exception:
                pass
        return "\n\n".join(parts) if parts else "<unavailable>"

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


def _build_summary_text(state: dict, window_label: str) -> str:
    sec = get_security_status()
    dpi_key = "nfqws2" if IS_LINUX else "winws2.exe"
    combine_status = get_combine_status()
    comp = check_competitors(own_winws2_running=bool(combine_status.get(dpi_key)), check_tuns=True)
    diag = diagnose_youtube_dns("www.youtube.com")
    foreign_tuns = get_active_foreign_tun_adapters()
    tun_status = read_tunnel_status()

    lines = [
        f"Kalitka Diagnostic Report ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
        "=" * 64,
        f"Log window        : {window_label}",
        f"OS                : {platform.system()} {platform.release()} ({platform.version()})",
        f"Python            : {sys.version.split()[0]}",
        f"Enabled modules   : {state.get('enabled_modules')}",
        f"Active tunnel     : {state.get('active_tunnel')}",
        f"Watchdog running  : {is_watchdog_running()}",
        f"Tunnel status     : {tun_status or '<none>'}",
        f"Autostart         : {is_autostart_installed()}",
        f"Geo updater       : {is_geo_updater_installed()}",
        f"Sub mode / AI chk : {state.get('geo_mode')} / {state.get('geo_last_checked_ai')}",
        f"Sub nodes (ok/tot): {state.get('geo_last_ok_count')} / {state.get('geo_last_total_count')}",
        f"Shortcuts (all)   : {has_all_shortcuts()}",
        f"WARP config exists: {WARP_CONFIG_FILE.exists()} (NOT included in zip)",
    ]
    if IS_WINDOWS:
        lines.extend([
            f"Smart App Control : {sec.sac_label}",
            f"Defender          : enabled={sec.defender_enabled}, realtime={sec.defender_realtime}, excluded={sec.app_dir_excluded}",
        ])
    else:
        lines.append(f"Linux env         : {sec.sac_label}, issues={sec.linux_issues}")

    lines.extend([
        f"kalitka-tun Up    : {is_adapter_up('kalitka-tun')}",
        f"Foreign TUNs      : {foreign_tuns}",
        f"Telegram running  : {is_telegram_running()}",
        f"Running processes : {combine_status}",
        f"Competing DPI     : processes={comp.processes}, services={comp.services}, windivert_busy={comp.windivert_busy_by_other}",
        f"VPN processes     : {comp.vpn_processes}",
        f"YouTube strategy  : {state.get('selected_strategy_name')} ({state.get('last_speed_mbps')} Mbps)",
        f"WARP SNI / top3   : sni={state.get('warp_sni')}, h2={state.get('warp_http2')}, speed={state.get('warp_speed_mbps')}, top3={state.get('warp_top_snis')}",
        f"WARP geosites     : {state.get('warp_geosites')}",
        f"DNS www.youtube.com: ok={diag.ok}, spoofed={diag.is_spoofed}, blocked={diag.dns_blocked}, system={diag.system_ips}, doh={diag.doh_ips}, err={diag.error}",
        "",
        "Network Summary:",
        _get_net_adapters_summary(),
    ])
    return "\n".join(lines) + "\n"


def build_diagnostic_report(hours: float | None = None) -> tuple[bool, Path | None, str]:
    """
    Create a sanitized ZIP diagnostic report on Desktop (or home dir on headless Linux) <= 20 MB raw.
    Includes errors_digest.txt with file stats, deduplicated issues, and short tails.
    Never includes warp_config.json private key, geo subscription URL, or proxy node credentials.
    """
    use_window = hours is not None and hours > 0
    now_local = datetime.now().astimezone()
    cutoff_utc: datetime | None = None
    if use_window and hours is not None:
        cutoff_utc = now_local.astimezone(timezone.utc) - timedelta(hours=hours)
        since_local = cutoff_utc.astimezone(now_local.tzinfo).strftime("%Y-%m-%d %H:%M:%S")
        window_label = f"last {hours:g}h (since {since_local})"
    else:
        window_label = "all (up to 20 MB raw)"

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

    sanitized_state = dict(state)
    for key in ("tg_secret", "geo_clash_api_secret", "geo_sub_url"):
        if sanitized_state.get(key):
            sanitized_state[key] = "<REDACTED>"
    if sanitized_state.get("geo_manual_links"):
        sanitized_state["geo_manual_links"] = [f"<REDACTED:{len(sanitized_state['geo_manual_links'])}>"]

    static_entries: list[tuple[str, bytes]] = [
        ("summary.txt", sanitize_text(_build_summary_text(state, window_label), extra_secrets).encode("utf-8")),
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
    raw_log_blobs: dict[str, bytes] = {}
    if cutoff_utc is not None and hours is not None:
        for arc_name, path in existing_logs:
            raw_log_blobs[arc_name] = _filter_log_since(path, cutoff_utc, hours, remaining_budget)
        sizes = {k: len(v) for k, v in raw_log_blobs.items()}
        budgets = _allocate_size_budgets(sizes, remaining_budget)
    else:
        sizes = {arc_name: path.stat().st_size for arc_name, path in existing_logs}
        budgets = _allocate_size_budgets(sizes, remaining_budget)

    desktop = get_desktop_dir()
    if IS_LINUX and not desktop.is_dir():
        desktop = desktop.parent
    desktop.mkdir(parents=True, exist_ok=True)

    stamp = now_local.strftime("%Y%m%d-%H%M")
    suffix = f"-{hours:g}h" if (use_window and hours is not None) else ""
    zip_path = desktop / f"kalitka-report{suffix}-{stamp}.zip"

    total_raw_written = 0
    digest_infos: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for arc_name, data in static_entries:
                zf.writestr(arc_name, data)
                total_raw_written += len(data)

            for arc_name, path in existing_logs:
                budget = budgets.get(arc_name, 0)
                if budget <= 0:
                    continue
                if cutoff_utc is not None:
                    raw_chunk = _trim_utf8_tail(raw_log_blobs[arc_name], budget)
                else:
                    raw_chunk = _read_tail_bytes(path, budget)
                decoded = raw_chunk.decode("utf-8", errors="replace")
                cleaned_text = sanitize_text(decoded, extra_secrets)
                digest_infos.append(_collect_log_digest_info(arc_name, cleaned_text, path.stat().st_size))
                zf.writestr(arc_name, cleaned_text.encode("utf-8"))
                total_raw_written += len(raw_chunk)

            digest_bytes = _format_errors_digest(window_label, digest_infos).encode("utf-8")
            zf.writestr("errors_digest.txt", digest_bytes)
            total_raw_written += len(digest_bytes)

        if IS_LINUX:
            from core.platform_utils import chown_to_real_user

            chown_to_real_user(zip_path)

        zip_size_mb = zip_path.stat().st_size / (1024 * 1024)
        raw_mb = total_raw_written / (1024 * 1024)
        logger.info(
            "Created sanitized diagnostic report (%s): %s (raw=%.2f MB, zip=%.2f MB)",
            window_label, zip_path, raw_mb, zip_size_mb,
        )

        if IS_WINDOWS:
            try:
                subprocess.Popen(f'explorer.exe /select,"{zip_path}"')
            except Exception:
                pass
        elif IS_LINUX and has_linux_gui():
            open_url_in_user_session(str(desktop))

        return True, zip_path, f"Отчёт создан [{window_label}] ({raw_mb:.2f} МБ логов → {zip_size_mb:.2f} МБ .zip): {zip_path}"
    except Exception as exc:
        logger.exception("Failed to build diagnostic report: %s", exc)
        return False, None, f"Ошибка создания отчёта: {exc}"
