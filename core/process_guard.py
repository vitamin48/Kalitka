from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from config.settings import APP_DIR, SERVICE_NAME
from core.platform_utils import IS_LINUX, IS_WINDOWS

logger = logging.getLogger(__name__)

COMPETING_PROCESS_NAMES = {
    "winws.exe",
    "winws2.exe",
    "goodbyedpi.exe",
    "zapret.exe",
    "zapret2ui.exe",
    "byedpi.exe",
    "ciadpi.exe",
    "spoofdpi.exe",
    "nfqws",
    "nfqws2",
    "tpws",
    "byedpi",
    "ciadpi",
    "spoofdpi",
}

COMPETING_SERVICE_KEYWORDS = (
    "zapret",
    "winws",
    "nfqws",
    "tpws",
    "goodbyedpi",
    "byedpi",
)

VPN_PROCESS_NAMES = {
    "happ.exe",
    "v2rayn.exe",
    "nekoray.exe",
    "nekobox.exe",
    "amneziavpn.exe",
    "wireguard.exe",
    "openvpn.exe",
    "openvpn-gui.exe",
    "clash-verge.exe",
    "warp-svc.exe",
    "cloudflare warp.exe",
    "openvpn",
    "nekobox",
    "nekoray",
    "amneziavpn",
    "clash-verge",
    "warp-svc",
    "happ",
    "v2rayn",
}

VPN_SERVICE_MAP = {
    "warp-svc.exe": "CloudflareWARP",
    "amneziavpn.exe": "AmneziaVPN-service",
    "warp-svc": "warp-svc",
}

FOREIGN_TUN_REGEX = re.compile(
    r"\b(tun\d*|utun\d*|wintun|wireguard|wg\d*|openvpn|amneziavpn|amnezia|happ|sing-tun|nekobox|cloudflarewarp|warp)\b"
    r"|tap-windows|wintun\s+userspace|vpn",
    re.IGNORECASE,
)

IGNORED_ADAPTER_REGEX = re.compile(
    r"hyper-v|vethernet|vmware|virtualbox|loopback|bluetooth|teredo|isatap|wan miniport|kernel debug"
    r"|\blo\b|docker|veth|virbr|\bbr-\w+",
    re.IGNORECASE,
)

_SPLIT_HALF_PREFIXES = {"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
_ZERO_DEFAULT_PREFIXES = {"0.0.0.0/0", "::/0", "default"}


@dataclass
class CompetitorReport:
    processes: list[tuple[int, str, str]] = field(default_factory=list)
    services: list[tuple[str, str]] = field(default_factory=list)
    windivert_busy_by_other: bool = False
    vpn_processes: list[tuple[int, str]] = field(default_factory=list)
    foreign_tun_adapters: list[tuple[str, str]] = field(default_factory=list)

    @property
    def has_conflicts(self) -> bool:
        return bool(self.processes or self.services or self.windivert_busy_by_other)


def _is_inside_app_dir(exe_path: str) -> bool:
    if not exe_path or exe_path == "<unknown>":
        return False
    try:
        app_resolved = str(APP_DIR.resolve()).lower().rstrip("\\/")
        exe_resolved = str(Path(exe_path).resolve()).lower()
        sep = "\\" if IS_WINDOWS else "/"
        return exe_resolved.startswith(app_resolved + sep)
    except Exception:
        return False


def _collect_winning_default_route_ifs(
        routes: list[dict],
        up_if_indices: set[int],
) -> set[int]:
    """
    Return InterfaceIndex values of UP adapters that actually capture internet traffic:
    - any adapter with split-half routes (0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1), OR
    - an adapter whose 0.0.0.0/0 or ::/0 route has the lowest total metric (RouteMetric + InterfaceMetric)
      and RouteMetric < 1000 (ignores dummy high-metric routes like Radmin VPN's 9256).
    """
    winning_ifs: set[int] = set()
    zero_candidates: list[tuple[int, str, int, int]] = []
    min_metric_by_family: dict[str, int] = {}

    for r in routes:
        if not isinstance(r, dict):
            continue
        try:
            if_idx = int(r.get("InterfaceIndex"))
        except (TypeError, ValueError):
            continue
        if if_idx not in up_if_indices:
            continue

        prefix = str(r.get("DestinationPrefix") or "").strip()
        if prefix in _SPLIT_HALF_PREFIXES:
            winning_ifs.add(if_idx)
            continue

        if prefix in _ZERO_DEFAULT_PREFIXES:
            family = str(r.get("_family") or ("ipv4" if "." in prefix else "ipv6"))
            try:
                route_metric = int(r.get("RouteMetric") or 0)
            except (TypeError, ValueError):
                route_metric = 0
            try:
                iface_metric = int(r.get("InterfaceMetric") or 0)
            except (TypeError, ValueError):
                iface_metric = 0
            effective = route_metric + iface_metric
            zero_candidates.append((if_idx, family, route_metric, effective))
            if family not in min_metric_by_family or effective < min_metric_by_family[family]:
                min_metric_by_family[family] = effective

    for if_idx, family, route_metric, effective in zero_candidates:
        if route_metric < 1000 and effective <= min_metric_by_family.get(family, effective):
            winning_ifs.add(if_idx)

    return winning_ifs


def _get_linux_active_foreign_tun_adapters(
        own_adapter_name: str,
        only_default_route: bool,
) -> list[tuple[str, str]]:
    if not shutil.which("ip"):
        return []

    found: list[tuple[str, str]] = []
    try:
        r_links = subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True, timeout=5)
        if r_links.returncode != 0 or not r_links.stdout.strip():
            return found

        links = json.loads(r_links.stdout)
        up_if_indices: set[int] = set()
        dev_to_idx: dict[str, int] = {}
        up_links: list[dict] = []

        for item in links:
            if not isinstance(item, dict):
                continue
            flags = [str(f).upper() for f in (item.get("flags") or [])]
            state = str(item.get("operstate") or "").upper()
            if "UP" not in flags and state not in ("UP", "UNKNOWN"):
                continue
            ifname = str(item.get("ifname") or "").strip()
            try:
                if_idx = int(item.get("ifindex"))
            except (TypeError, ValueError):
                continue
            up_if_indices.add(if_idx)
            dev_to_idx[ifname] = if_idx
            up_links.append(item)

        winning_ifs: set[int] = set()
        if only_default_route:
            norm_routes: list[dict] = []
            for family_flag, family_name in (("-4", "ipv4"), ("-6", "ipv6")):
                r_rt = subprocess.run(
                    ["ip", "-j", family_flag, "route", "show"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if r_rt.returncode != 0 or not r_rt.stdout.strip():
                    continue
                for rt in json.loads(r_rt.stdout):
                    if not isinstance(rt, dict):
                        continue
                    dst = str(rt.get("dst") or "").strip()
                    if dst not in _SPLIT_HALF_PREFIXES and dst not in _ZERO_DEFAULT_PREFIXES:
                        continue
                    dev = str(rt.get("dev") or "").strip()
                    if dev not in dev_to_idx:
                        continue
                    norm_routes.append({
                        "InterfaceIndex": dev_to_idx[dev],
                        "DestinationPrefix": dst,
                        "_family": family_name,
                        "RouteMetric": int(rt.get("metric") or 0),
                        "InterfaceMetric": 0,
                    })
            winning_ifs = _collect_winning_default_route_ifs(norm_routes, up_if_indices)

        own_low = own_adapter_name.lower()
        for item in up_links:
            ifname = str(item.get("ifname") or "").strip()
            desc = str(item.get("linkinfo", {}).get("info_kind") or item.get("link_type") or "tun")
            if not ifname or ifname.lower() == own_low:
                continue
            combined = f"{ifname} {desc}"
            if IGNORED_ADAPTER_REGEX.search(combined):
                continue
            if not FOREIGN_TUN_REGEX.search(combined):
                continue

            if only_default_route:
                if_idx = dev_to_idx.get(ifname, -1)
                if if_idx not in winning_ifs:
                    logger.debug("Skipping non-internet/split-tunnel Linux interface '%s' (%s)", ifname, desc)
                    continue
            found.append((ifname, desc))
    except Exception as exc:
        logger.debug("Failed to inspect Linux TUN adapters: %s", exc)
    return found


def get_active_foreign_tun_adapters(
        own_adapter_name: str = "kalitka-tun",
        only_default_route: bool = False,
) -> list[tuple[str, str]]:
    """
    Detect currently UP foreign VPN/TUN network adapters (ignoring our own kalitka-tun).
    When only_default_route=True, ignores idle, split-tunnel (e.g. local OpenVPN/WireGuard),
    and high-metric virtual LAN adapters (e.g. Radmin VPN) that do not actually win internet routing.
    """
    if IS_LINUX:
        return _get_linux_active_foreign_tun_adapters(own_adapter_name, only_default_route)

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | "
        "Select-Object Name,InterfaceDescription,InterfaceIndex);"
        "$defaultPrefixes = @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1');"
        "$routes = @(Get-NetRoute | Where-Object { $defaultPrefixes -contains $_.DestinationPrefix } | "
        "Select-Object InterfaceIndex,DestinationPrefix,RouteMetric,InterfaceMetric);"
        "@{adapters=$adapters; routes=$routes} | ConvertTo-Json -Compress"
    )
    found: list[tuple[str, str]] = []
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return found

        parsed = json.loads(res.stdout.strip())
        if not isinstance(parsed, dict):
            return found

        adapters = parsed.get("adapters") or []
        if isinstance(adapters, dict):
            adapters = [adapters]

        up_if_indices: set[int] = set()
        for item in adapters:
            if not isinstance(item, dict):
                continue
            try:
                up_if_indices.add(int(item.get("InterfaceIndex")))
            except (TypeError, ValueError):
                pass

        default_route_if_indices: set[int] = set()
        if only_default_route:
            routes = parsed.get("routes") or []
            if isinstance(routes, dict):
                routes = [routes]
            default_route_if_indices = _collect_winning_default_route_ifs(routes, up_if_indices)

        own_low = own_adapter_name.lower()
        for item in adapters:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "").strip()
            desc = str(item.get("InterfaceDescription") or "").strip()
            if not name or name.lower() == own_low:
                continue
            combined = f"{name} {desc}"
            if IGNORED_ADAPTER_REGEX.search(combined):
                continue
            if not FOREIGN_TUN_REGEX.search(combined):
                continue

            if only_default_route:
                try:
                    if_idx = int(item.get("InterfaceIndex"))
                except (TypeError, ValueError):
                    if_idx = -1
                if if_idx not in default_route_if_indices:
                    logger.debug(
                        "Skipping non-internet/split-tunnel/high-metric VPN adapter '%s' (%s, ifIndex=%s)",
                        name, desc, if_idx,
                    )
                    continue

            found.append((name, desc))
    except Exception as exc:
        logger.debug("Failed to inspect active TUN adapters: %s", exc)
    return found


def _query_service_state(service_name: str) -> str | None:
    if IS_LINUX:
        if not shutil.which("systemctl"):
            return None
        try:
            res = subprocess.run(
                ["systemctl", "is-active", service_name],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.stdout.strip().lower() == "active":
                return "RUNNING"
        except Exception:
            pass
        return None

    try:
        res = subprocess.run(
            ["sc.exe", "query", service_name],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=5,
        )
        if res.returncode != 0:
            return None
        for line in res.stdout.splitlines():
            if "STATE" in line or "СОСТОЯНИЕ" in line:
                return line.strip()
        return "EXISTS"
    except Exception as exc:
        logger.debug("sc query %s error: %s", service_name, exc)
        return None


def _list_running_services() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if IS_LINUX:
        if not shutil.which("systemctl"):
            return found
        try:
            res = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"],
                capture_output=True,
                text=True,
                timeout=6,
            )
            for raw in res.stdout.splitlines():
                parts = raw.strip().split(None, 4)
                if not parts:
                    continue
                unit = parts[0]
                desc = parts[4] if len(parts) >= 5 else unit
                low = unit.lower()
                if low.startswith("kalitka"):
                    continue
                if any(k in low or k in desc.lower() for k in COMPETING_SERVICE_KEYWORDS):
                    found.append((unit, desc))
        except Exception as exc:
            logger.debug("systemctl list-units failed: %s", exc)
        return found

    try:
        res = subprocess.run(
            ["sc.exe", "query", "type=", "service", "state=", "active"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=10,
        )
        current_name = ""
        for raw in res.stdout.splitlines():
            line = raw.strip()
            if line.startswith("SERVICE_NAME:") or line.startswith("ИМЯ_СЛУЖБЫ:"):
                current_name = line.split(":", 1)[1].strip()
            elif (line.startswith("DISPLAY_NAME:") or line.startswith("ВЫВОДИМОЕ_ИМЯ:")) and current_name:
                display = line.split(":", 1)[1].strip()
                low_name = current_name.lower()
                low_disp = display.lower()
                if low_name != SERVICE_NAME.lower():
                    if any(k in low_name or k in low_disp for k in COMPETING_SERVICE_KEYWORDS):
                        found.append((current_name, display))
                current_name = ""
    except Exception as exc:
        logger.exception("Failed to enumerate active services: %s", exc)
    return found


def check_competitors(
        own_winws2_running: bool = False,
        check_tuns: bool = False,
        only_default_route_tuns: bool = False,
) -> CompetitorReport:
    """Detect competing DPI bypass processes/services, occupied WinDivert, and running VPN clients."""
    report = CompetitorReport()
    own_dpi_names = {"nfqws2"} if IS_LINUX else {"winws2.exe"}
    singbox_names = {"sing-box", "xray"} if IS_LINUX else {"sing-box.exe", "xray.exe"}

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name_orig = proc.info.get("name") or ""
            name = name_orig.lower()
            exe = proc.info.get("exe") or "<unknown>"

            if name in COMPETING_PROCESS_NAMES:
                if own_winws2_running and name in own_dpi_names and _is_inside_app_dir(exe):
                    continue
                report.processes.append((proc.info["pid"], name_orig, exe))
            elif name in VPN_PROCESS_NAMES:
                report.vpn_processes.append((proc.info["pid"], name_orig))
            elif name in singbox_names and not _is_inside_app_dir(exe):
                report.vpn_processes.append((proc.info["pid"], name_orig))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    report.services = _list_running_services()

    if IS_WINDOWS and not own_winws2_running and not report.processes:
        for drv in ("WinDivert", "WinDivert14"):
            state = _query_service_state(drv)
            if state and "RUNNING" in state.upper():
                report.windivert_busy_by_other = True
                logger.warning("Driver %s is currently RUNNING without our process: %s", drv, state)

    if check_tuns:
        report.foreign_tun_adapters = get_active_foreign_tun_adapters(only_default_route=only_default_route_tuns)

    logger.info(
        "Competitor check: processes=%s, services=%s, windivert_busy=%s, vpn=%s, foreign_tuns=%s",
        report.processes,
        report.services,
        report.windivert_busy_by_other,
        report.vpn_processes,
        report.foreign_tun_adapters,
    )
    return report


def stop_competitors(report: CompetitorReport) -> list[str]:
    """Stop competing DPI bypass services/processes after explicit user confirmation."""
    actions: list[str] = []

    for svc_name, _ in report.services:
        try:
            if IS_LINUX:
                res = subprocess.run(["systemctl", "stop", svc_name], capture_output=True, text=True, timeout=10)
            else:
                res = subprocess.run(
                    ["sc.exe", "stop", svc_name],
                    capture_output=True,
                    text=True,
                    encoding="cp866",
                    errors="replace",
                    timeout=10,
                )
            if res.returncode == 0:
                actions.append(f"Служба '{svc_name}' остановлена.")
            else:
                actions.append(f"Служба '{svc_name}': {res.stdout.strip() or res.stderr.strip()}")
        except Exception as exc:
            actions.append(f"Не удалось остановить службу '{svc_name}': {exc}")

    time.sleep(0.4)

    for pid, name, _ in report.processes:
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except psutil.TimeoutExpired:
                proc.kill()
            actions.append(f"Процесс '{name}' (PID {pid}) завершён.")
        except psutil.NoSuchProcess:
            actions.append(f"Процесс '{name}' (PID {pid}) уже завершился.")
        except Exception as exc:
            actions.append(f"Не удалось завершить '{name}' (PID {pid}): {exc}")

    if IS_WINDOWS and (report.windivert_busy_by_other or report.processes or report.services):
        for drv in ("WinDivert", "WinDivert14"):
            state = _query_service_state(drv)
            if state and "RUNNING" in state.upper():
                subprocess.run(["sc.exe", "stop", drv], capture_output=True, timeout=8)
                actions.append(f"Драйвер {drv} остановлен.")

    logger.info("Stopped competitors: %s", actions)
    return actions


def stop_vpn_conflicts(report: CompetitorReport) -> list[str]:
    """Stop ONLY running conflicting VPN processes/services without uninstalling them from disk."""
    actions: list[str] = []
    stopped_services: set[str] = set()

    for _, name in report.vpn_processes:
        svc = VPN_SERVICE_MAP.get(name.lower())
        if svc and svc not in stopped_services:
            stopped_services.add(svc)
            try:
                state = _query_service_state(svc)
                if state and "RUNNING" in state.upper():
                    if IS_LINUX:
                        subprocess.run(["systemctl", "stop", svc], capture_output=True, timeout=10)
                    else:
                        subprocess.run(["sc.exe", "stop", svc], capture_output=True, timeout=10)
                    actions.append(f"Служба '{svc}' временно остановлена (программа не удалена).")
            except Exception as exc:
                actions.append(f"Не удалось остановить службу '{svc}': {exc}")

    if stopped_services:
        time.sleep(0.8)

    for pid, name in report.vpn_processes:
        try:
            proc = psutil.Process(pid)
            if proc.is_running():
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except psutil.TimeoutExpired:
                    proc.kill()
                actions.append(f"Процесс '{name}' (PID {pid}) закрыт.")
        except psutil.NoSuchProcess:
            continue
        except Exception as exc:
            actions.append(f"Не удалось закрыть '{name}' (PID {pid}): {exc}")

    logger.info("Stopped conflicting VPN processes/services: %s", actions)
    return actions
