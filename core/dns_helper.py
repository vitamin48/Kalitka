from __future__ import annotations

import ipaddress
import json
import logging
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from core.platform_utils import IS_LINUX, IS_WINDOWS

logger = logging.getLogger(__name__)

VIRTUAL_ADAPTER_KEYWORDS = (
    "wintun",
    "wireguard",
    "tap-",
    "tun",
    "happ",
    "hyper-v",
    "vethernet",
    "vmware",
    "virtualbox",
    "host-only",
    "loopback",
    "bluetooth",
    "vpn",
    "radmin",
    "hamachi",
    "zerotier",
    "tailscale",
    "wi-fi direct",
    "virtual adapter",
    "teredo",
    "isatap",
    "nekobox",
    "sing-box",
    "sing-tun",
    "xray",
    "docker",
    "veth",
    "virbr",
    "br-",
    "kalitka",
)

GOOGLE_YOUTUBE_PREFIXES = (
    ipaddress.ip_network("142.250.0.0/15"),
    ipaddress.ip_network("172.217.0.0/16"),
    ipaddress.ip_network("173.194.0.0/16"),
    ipaddress.ip_network("216.58.192.0/19"),
    ipaddress.ip_network("209.85.128.0/17"),
    ipaddress.ip_network("64.233.160.0/19"),
    ipaddress.ip_network("74.125.0.0/16"),
    ipaddress.ip_network("108.177.0.0/17"),
    ipaddress.ip_network("216.239.32.0/19"),
    ipaddress.ip_network("192.178.0.0/15"),
    ipaddress.ip_network("72.14.192.0/18"),
    ipaddress.ip_network("66.102.0.0/20"),
    ipaddress.ip_network("66.249.64.0/19"),
    ipaddress.ip_network("64.18.0.0/20"),
)

FAKEIP_NET_V4 = ipaddress.ip_network("198.18.0.0/15")

DOH_PROVIDERS = {
    "google": {
        "label": "Google DNS (8.8.8.8 / 8.8.4.4)",
        "servers": ["8.8.8.8", "8.8.4.4"],
        "template": "https://dns.google/dns-query",
        "probe_url": "https://8.8.8.8/resolve",
        "dot_servers": ["8.8.8.8#dns.google", "8.8.4.4#dns.google"],
    },
    "cloudflare": {
        "label": "Cloudflare DNS (1.1.1.1 / 1.0.0.1)",
        "servers": ["1.1.1.1", "1.0.0.1"],
        "template": "https://cloudflare-dns.com/dns-query",
        "probe_url": "https://1.1.1.1/dns-query",
        "dot_servers": ["1.1.1.1#cloudflare-dns.com", "1.0.0.1#cloudflare-dns.com"],
    },
}

LINUX_RESOLVED_DROPIN = Path("/etc/systemd/resolved.conf.d/kalitka.conf")


@dataclass
class DnsDiagnostic:
    ok: bool = False
    system_ips: list[str] = field(default_factory=list)
    doh_ips: list[str] = field(default_factory=list)
    doh_provider: str = ""
    is_spoofed: bool = False
    dns_blocked: bool = False
    error: str = ""


@dataclass
class NetworkAdapterInfo:
    alias: str
    description: str
    interface_index: int
    status: str


def query_doh_host(provider: str = "google", host: str = "www.youtube.com") -> tuple[bool, list[str], float]:
    """Query DoH server directly by IP (bypasses poisoned system DNS)."""
    cfg = DOH_PROVIDERS[provider]
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=4.0, trust_env=False) as client:
            resp = client.get(
                cfg["probe_url"],
                params={"name": host, "type": "A"},
                headers={"Accept": "application/dns-json"},
            )
            if resp.status_code != 200:
                return False, [], 0.0
            data = resp.json()
            ips = [
                str(ans.get("data"))
                for ans in (data.get("Answer") or [])
                if ans.get("type") == 1 and ans.get("data")
            ]
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if ips:
                logger.debug("DoH (%s) resolved %s -> %s in %.1fms", provider, host, ips, elapsed_ms)
                return True, ips, elapsed_ms
    except Exception as exc:
        logger.debug("DoH probe (%s) failed: %s", provider, exc)
    return False, [], 0.0


def probe_working_doh_provider(host: str = "www.youtube.com") -> tuple[str, list[str]] | None:
    """Return ('google' | 'cloudflare', doh_ips) for the first responsive DoH provider."""
    for provider in ("google", "cloudflare"):
        ok, ips, _ = query_doh_host(provider=provider, host=host)
        if ok and ips:
            return provider, ips
    return None


def _is_google_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in GOOGLE_YOUTUBE_PREFIXES)


def _is_fakeip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.version == 4 and addr in FAKEIP_NET_V4
    except ValueError:
        return False


def _is_local_or_bogus_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified:
        return True
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def _same_slash16(ip_a: str, ip_b: str) -> bool:
    try:
        a = ipaddress.ip_address(ip_a)
        b = ipaddress.ip_address(ip_b)
        if a.version != 4 or b.version != 4:
            return False
        return a.packed[:2] == b.packed[:2]
    except ValueError:
        return False


def _get_active_dns_servers_summary() -> str:
    if IS_LINUX:
        if shutil.which("resolvectl"):
            try:
                res = subprocess.run(["resolvectl", "dns"], capture_output=True, text=True, timeout=4)
                if res.returncode == 0 and res.stdout.strip():
                    lines = [ln.strip() for ln in res.stdout.splitlines() if ":" in ln and ln.split(":", 1)[1].strip()]
                    if lines:
                        return "; ".join(lines[:4])
            except Exception:
                pass
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            try:
                servers = [
                    ln.split()[1]
                    for ln in resolv.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip().startswith("nameserver ") and len(ln.split()) >= 2
                ]
                return ", ".join(servers)
            except OSError:
                pass
        return ""

    try:
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            parsed = json.loads(res.stdout.strip())
            if isinstance(parsed, dict):
                parsed = [parsed]
            parts = [f"{item.get('InterfaceAlias')}: {','.join(item.get('ServerAddresses') or [])}" for item in parsed]
            return "; ".join(parts)
    except Exception:
        pass
    return ""


def diagnose_youtube_dns(host: str = "www.youtube.com") -> DnsDiagnostic:
    """Resolve host via system DNS and cross-check against DoH to detect ISP DNS spoofing or blocking."""
    diag = DnsDiagnostic()

    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ipv4s = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
        all_ips = sorted({info[4][0] for info in infos})
        diag.system_ips = ipv4s or all_ips
    except socket.gaierror as exc:
        dns_details = _get_active_dns_servers_summary()
        doh_res = probe_working_doh_provider(host=host)
        if doh_res:
            diag.doh_provider, diag.doh_ips = doh_res
            diag.dns_blocked = True
            diag.error = (
                    f"Системный DNS не разрешает {host} ({exc}), "
                    f"но через DoH ({diag.doh_provider}) домен доступен: {', '.join(diag.doh_ips[:2])}"
                    + (f" | Активные DNS: {dns_details}" if dns_details else "")
            )
            logger.warning(
                "System DNS failed for %s (%s), but DoH (%s) resolved -> %s | %s",
                host, exc, diag.doh_provider, diag.doh_ips, dns_details,
            )
            return diag

        diag.error = f"{exc}" + (f" | Активные DNS: {dns_details}" if dns_details else "")
        logger.error("System DNS failed for %s (DoH also unreachable): %s", host, diag.error)
        return diag

    # Note: 198.18.0.0/15 is expected when sing-box FakeIP TUN is already running
    if any(_is_fakeip(ip) for ip in diag.system_ips):
        diag.ok = True
        logger.info("System DNS returned FakeIP (sing-box active) for %s -> %s", host, diag.system_ips)
        return diag

    if any(_is_local_or_bogus_ip(ip) for ip in diag.system_ips):
        doh_res = probe_working_doh_provider(host=host)
        if doh_res:
            diag.doh_provider, diag.doh_ips = doh_res
        diag.is_spoofed = True
        diag.ok = False
        diag.error = f"Подмена DNS (локальный/серый IP {', '.join(diag.system_ips)})"
        logger.warning("DNS spoof detected (local/bogus IP): %s", diag.system_ips)
        return diag

    if any(_is_google_ip(ip) for ip in diag.system_ips):
        diag.ok = True
        logger.info("System DNS OK (verified Google IP) for %s -> %s", host, diag.system_ips)
        return diag

    doh_res = probe_working_doh_provider(host=host)
    if doh_res:
        diag.doh_provider, diag.doh_ips = doh_res
        if any(_same_slash16(sys_ip, doh_ip) for sys_ip in diag.system_ips for doh_ip in diag.doh_ips):
            diag.ok = True
            logger.info("System DNS OK (matched DoH /16) for %s -> %s", host, diag.system_ips)
            return diag

        diag.is_spoofed = True
        diag.ok = False
        diag.error = (
            f"Подмена DNS провайдером! Система вернула {', '.join(diag.system_ips)}, "
            f"а реальный IP через DoH ({diag.doh_provider}): {', '.join(diag.doh_ips[:2])}"
        )
        logger.warning("DNS spoofing detected! system=%s doh(%s)=%s", diag.system_ips, diag.doh_provider, diag.doh_ips)
        return diag

    diag.ok = True
    logger.info("System DNS resolved %s -> %s (DoH cross-check unavailable)", host, diag.system_ips)
    return diag


def check_system_dns(host: str = "www.youtube.com") -> tuple[bool, list[str], str]:
    diag = diagnose_youtube_dns(host=host)
    return diag.ok, diag.system_ips, diag.error


def _detect_linux_physical_adapter() -> NetworkAdapterInfo | None:
    if not shutil.which("ip"):
        return None
    try:
        r_routes = subprocess.run(["ip", "-j", "-4", "route", "show", "default"], capture_output=True, text=True,
                                  timeout=5)
        r_links = subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True, timeout=5)
        if r_routes.returncode != 0 or r_links.returncode != 0:
            return None

        routes = json.loads(r_routes.stdout or "[]")
        links = json.loads(r_links.stdout or "[]")
        link_map = {str(it.get("ifname") or ""): it for it in links if isinstance(it, dict)}

        routes.sort(key=lambda r: int(r.get("metric") or 0))
        for rt in routes:
            dev = str(rt.get("dev") or "")
            if not dev or any(k in dev.lower() for k in VIRTUAL_ADAPTER_KEYWORDS):
                continue
            info = link_map.get(dev) or {}
            return NetworkAdapterInfo(
                alias=dev,
                description=str(info.get("link_type") or dev),
                interface_index=int(info.get("ifindex") or 0),
                status=str(info.get("operstate") or "UP"),
            )

        for it in links:
            dev = str(it.get("ifname") or "")
            state = str(it.get("operstate") or "").upper()
            if not dev or dev == "lo" or state not in ("UP", "UNKNOWN"):
                continue
            if any(k in dev.lower() for k in VIRTUAL_ADAPTER_KEYWORDS):
                continue
            return NetworkAdapterInfo(
                alias=dev,
                description=str(it.get("link_type") or dev),
                interface_index=int(it.get("ifindex") or 0),
                status=state,
            )
    except Exception as exc:
        logger.warning("Failed to detect active Linux physical adapter: %s", exc)
    return None


def detect_active_physical_adapter() -> NetworkAdapterInfo | None:
    """Detect the primary physical network adapter used for default internet routing."""
    if IS_LINUX:
        return _detect_linux_physical_adapter()

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | "
        "Sort-Object { $_.RouteMetric + $_.InterfaceMetric };"
        "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' };"
        "$result = @();"
        "foreach ($r in $routes) {"
        "  $a = $adapters | Where-Object { $_.ifIndex -eq $r.ifIndex } | Select-Object -First 1;"
        "  if ($a) { $result += @{alias=$a.Name; desc=$a.InterfaceDescription; idx=[int]$a.ifIndex; status=[string]$a.Status} }"
        "}"
        "if ($result.Count -eq 0) {"
        "  foreach ($a in $adapters) { $result += @{alias=$a.Name; desc=$a.InterfaceDescription; idx=[int]$a.ifIndex; status=[string]$a.Status} }"
        "}"
        "$result | ConvertTo-Json -Compress"
    )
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
            return None
        parsed = json.loads(res.stdout.strip())
        if isinstance(parsed, dict):
            parsed = [parsed]

        for item in parsed:
            alias = str(item.get("alias") or "")
            desc = str(item.get("desc") or "")
            combined = f"{alias} {desc}".lower()
            if any(k in combined for k in VIRTUAL_ADAPTER_KEYWORDS):
                continue
            return NetworkAdapterInfo(
                alias=alias,
                description=desc,
                interface_index=int(item["idx"]),
                status=str(item.get("status") or "Up"),
            )
    except Exception as exc:
        logger.warning("Failed to detect active physical adapter: %s", exc)
    return None


def _enable_linux_encrypted_dns(adapter: NetworkAdapterInfo, provider: str = "google") -> tuple[bool, list[str]]:
    cfg = DOH_PROVIDERS.get(provider, DOH_PROVIDERS["google"])
    servers = cfg["servers"]
    dot_servers = cfg["dot_servers"]
    logs: list[str] = []

    if shutil.which("resolvectl") and Path("/run/systemd/resolve").exists():
        try:
            LINUX_RESOLVED_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            dropin_body = (
                "[Resolve]\n"
                f"DNS={' '.join(dot_servers)}\n"
                "DNSOverTLS=yes\n"
            )
            LINUX_RESOLVED_DROPIN.write_text(dropin_body, encoding="utf-8")
            subprocess.run(["systemctl", "restart", "systemd-resolved"], capture_output=True, timeout=10)
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=5)
            logs.append(f"Включён шифрованный DNS (DoT) в systemd-resolved: {', '.join(servers)}.")
            logs.append(f"Кэш DNS очищен; конфиг: {LINUX_RESOLVED_DROPIN}.")
            return True, logs
        except Exception as exc:
            logger.warning("Failed to configure systemd-resolved DoT: %s", exc)

    # Fallback (e.g. WSL2 without systemd-resolved): set clean nameservers in /etc/resolv.conf
    try:
        resolv = Path("/etc/resolv.conf")
        lines = [f"nameserver {s}" for s in servers]
        resolv.write_text("\n".join(lines) + "\n", encoding="utf-8")
        logs.append(f"Назначены чистые DNS {', '.join(servers)} в /etc/resolv.conf (интерфейс {adapter.alias}).")
        return True, logs
    except Exception as exc:
        logs.append(f"Не удалось настроить DNS на Linux: {exc}")
        return False, logs


def enable_windows_doh(adapter: NetworkAdapterInfo, provider: str = "google") -> tuple[bool, list[str]]:
    """Configure encrypted DNS (DoH on Windows 11, DoT/systemd-resolved on Linux) and flush cache."""
    if IS_LINUX:
        return _enable_linux_encrypted_dns(adapter, provider=provider)

    cfg = DOH_PROVIDERS.get(provider, DOH_PROVIDERS["google"])
    servers = cfg["servers"]
    template = cfg["template"]
    logs: list[str] = []

    servers_ps = ",".join(f"'{s}'" for s in servers)
    ps_script = (
        "$ErrorActionPreference = 'Stop';"
        f"$idx = {adapter.interface_index};"
        f"$servers = @({servers_ps});"
        f"$tpl = '{template}';"
        "$hasDoh = [bool](Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue);"
        "$dohApplied = $false;"
        "if ($hasDoh) {"
        "  foreach ($s in $servers) {"
        "    try {"
        "      Set-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $False -AutoUpgrade $True;"
        "      $dohApplied = $true;"
        "    } catch {"
        "      try {"
        "        Add-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $False -AutoUpgrade $True;"
        "        $dohApplied = $true;"
        "      } catch {"
        "        & netsh.exe dns add encryption server=$s dohtemplate=$tpl autoupgrade=yes udpfallback=no | Out-Null;"
        "        if ($LASTEXITCODE -eq 0) { $dohApplied = $true }"
        "      }"
        "    }"
        "  }"
        "}"
        "Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $servers;"
        "Clear-DnsClientCache;"
        "Write-Output ('DOH_APPLIED=' + $dohApplied)"
    )

    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)

        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            logger.error("enable_windows_doh failed: %s", err)
            logs.append(f"Не удалось настроить DNS на '{adapter.alias}': {err}")
            return False, logs

        doh_applied = "DOH_APPLIED=True" in res.stdout
        logs.append(f"На '{adapter.alias}' установлены DNS: {', '.join(servers)}.")
        if doh_applied:
            logs.append(f"Шифрованный DNS (DoH) включён ({template}, без отката на UDP).")
        else:
            logs.append(
                "Встроенный DoH недоступен в этой версии Windows (вероятно Windows 10) — заданы чистые DNS без DoH.")
        logs.append("Кэш DNS Windows очищен.")
        logger.info("Configured DNS (%s, doh=%s) on %s", provider, doh_applied, adapter.alias)
        return True, logs
    except Exception as exc:
        logger.exception("enable_windows_doh exception: %s", exc)
        logs.append(f"Ошибка настройки DoH: {exc}")
        return False, logs


def _heal_linux_adapter(adapter: NetworkAdapterInfo) -> tuple[bool, list[str]]:
    logs: list[str] = []
    if shutil.which("resolvectl"):
        try:
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=5)
            logs.append("Кэш systemd-resolved очищен (resolvectl flush-caches).")
        except Exception as exc:
            logs.append(f"resolvectl flush-caches: {exc}")

    if shutil.which("nmcli"):
        try:
            subprocess.run(["nmcli", "device", "disconnect", adapter.alias], capture_output=True, timeout=8)
            time.sleep(1.5)
            res = subprocess.run(["nmcli", "device", "connect", adapter.alias], capture_output=True, text=True,
                                 timeout=15)
            if res.returncode == 0:
                logs.append(f"Подключение '{adapter.alias}' переподключено через NetworkManager.")
                time.sleep(1.5)
                return True, logs
        except Exception as exc:
            logs.append(f"nmcli reconnect warning: {exc}")

    if shutil.which("ip"):
        try:
            subprocess.run(["ip", "link", "set", "dev", adapter.alias, "down"], capture_output=True, timeout=5)
            time.sleep(1.5)
            subprocess.run(["ip", "link", "set", "dev", adapter.alias, "up"], capture_output=True, timeout=5)
            time.sleep(2.0)
            logs.append(f"Интерфейс '{adapter.alias}' перезапущен (ip link down/up).")
            return True, logs
        except Exception as exc:
            logs.append(f"Ошибка перезапуска '{adapter.alias}': {exc}")
            return False, logs

    return False, logs


def heal_network_adapter(adapter: NetworkAdapterInfo) -> tuple[bool, list[str]]:
    """Flush DNS, reset leftover local VPN DNS if present, and cycle adapter."""
    if IS_LINUX:
        return _heal_linux_adapter(adapter)

    logs: list[str] = []

    try:
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)
        logs.append("Кэш DNS Windows очищен (ipconfig /flushdns).")
    except Exception as exc:
        logs.append(f"Не удалось выполнить ipconfig /flushdns: {exc}")

    try:
        dns_res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"(Get-DnsClientServerAddress -InterfaceIndex {adapter.interface_index} -AddressFamily IPv4).ServerAddresses | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        if dns_res.returncode == 0 and dns_res.stdout.strip():
            addrs = json.loads(dns_res.stdout.strip())
            if isinstance(addrs, str):
                addrs = [addrs]
            if any(a.startswith(("127.", "198.18.", "198.19.", "172.19.")) for a in (addrs or [])):
                subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-Command",
                        f"Set-DnsClientServerAddress -InterfaceIndex {adapter.interface_index} -ResetServerAddresses",
                    ],
                    capture_output=True,
                    timeout=6,
                )
                logs.append(
                    f"На '{adapter.alias}' обнаружен зависший локальный DNS ({', '.join(addrs)}) — сброшен на DHCP.")
    except Exception as exc:
        logger.debug("DNS check/reset warning: %s", exc)

    escaped_alias = adapter.alias.replace("'", "''")
    try:
        dis = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Disable-NetAdapter -Name '{escaped_alias}' -Confirm:$false"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if dis.returncode != 0:
            err = dis.stderr.strip() or dis.stdout.strip()
            logs.append(f"Не удалось отключить '{adapter.alias}': {err}")
            return False, logs
        logs.append(f"Подключение '{adapter.alias}' отключено.")
        time.sleep(2.0)

        en = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Enable-NetAdapter -Name '{escaped_alias}' -Confirm:$false"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if en.returncode != 0:
            err = en.stderr.strip() or en.stdout.strip()
            logs.append(f"Не удалось включить '{adapter.alias}': {err}")
            return False, logs
        logs.append(f"Подключение '{adapter.alias}' включено, ожидаю сеть...")

        for _ in range(12):
            time.sleep(1.0)
            st_res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", f"(Get-NetAdapter -Name '{escaped_alias}').Status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if st_res.stdout.strip().lower() == "up":
                time.sleep(1.5)
                logs.append(f"Подключение '{adapter.alias}' снова активно.")
                return True, logs

        logs.append(f"Адаптер '{adapter.alias}' включён, но ещё получает IP-адрес.")
        return True, logs
    except Exception as exc:
        logger.exception("heal_network_adapter failed: %s", exc)
        logs.append(f"Ошибка перезапуска адаптера: {exc}")
        return False, logs
