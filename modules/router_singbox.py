from __future__ import annotations

import json
import logging
import subprocess
import time
from pathlib import Path

from config.settings import (
    RULESETS_DIR,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    SINGBOX_LOG_FILE,
)
from core.dns_helper import DOH_PROVIDERS, probe_working_doh_provider
from core.updater import load_geosite_catalog

logger = logging.getLogger(__name__)

TELEGRAM_PROCESS_NAMES = [
    "Telegram.exe",
    "AyuGram.exe",
    "Unigram.exe",
]

TELEGRAM_DOMAINS = [
    "telegram.org",
    "t.me",
    "telegram.me",
    "telegra.ph",
    "tdesktop.com",
    "telesco.pe",
    "tg.dev",
]

TELEGRAM_IP_CIDRS = [
    "91.105.192.0/23",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "149.154.160.0/20",
    "185.76.151.0/24",
]

RUSSIAN_TLDS = [".ru", ".su", ".xn--p1ai"]

_DNS_PROVIDER_CACHE_TTL_SEC = 600.0
_cached_dns_provider: tuple[float, str] | None = None


def _resolve_direct_doh_server(preferred_provider: str | None = None) -> dict:
    """Pick a responsive DoH server (Google 8.8.8.8 with Cloudflare 1.1.1.1 fallback)."""
    global _cached_dns_provider

    provider = preferred_provider if preferred_provider in DOH_PROVIDERS else None
    if provider is None:
        now = time.monotonic()
        if _cached_dns_provider is not None and (now - _cached_dns_provider[0]) < _DNS_PROVIDER_CACHE_TTL_SEC:
            provider = _cached_dns_provider[1]
        else:
            probed = probe_working_doh_provider("www.youtube.com")
            provider = probed[0] if probed else "google"
            _cached_dns_provider = (now, provider)
            logger.info("sing-box dns-direct provider selected: %s", provider)

    primary_ip = DOH_PROVIDERS[provider]["servers"][0]
    return {
        "type": "https",
        "tag": "dns-direct",
        "server": primary_ip,
        "server_port": 443,
        "path": "/dns-query",
    }


def read_domain_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    items: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw.strip().lower()
        if not ln or ln.startswith("#"):
            continue
        if ln not in items:
            items.append(ln)
    return items


def build_singbox_config(state: dict, enabled_modules: list[str], dns_provider: str | None = None) -> dict:
    """
    Build unified sing-box 1.12+ TUN configuration:
    - Own bypass executables -> direct (placed ABOVE hijack-dns to avoid DNS interception)
    - RU domains, private IPs -> direct (and RU TLDs pinned to dns-direct before FakeIP)
    - YouTube / Discord -> direct (if handled by Zapret2 modules, so winws2 intercepts them)
    - Telegram web domains (telegram.org, t.me, tdesktop.com, etc.) -> ALWAYS via warp-out when WARP is enabled
    - Telegram + WARP -> UDP calls from Telegram go to warp-out (TCP stays on tg-ws-proxy)
    - WARP only (no Telegram module) -> ALL Telegram traffic (TCP + UDP + domains) goes to warp-out
    - Selected local .srs rule_sets -> warp-out (only domain-only rule_sets are added to dns.rules for FakeIP)
    - domains_warp.txt -> warp-out + FakeIP
    """
    warp_socks_port = int(state.get("warp_socks_port") or 1080)
    selected_geosites = list(state.get("warp_geosites") or [])

    if "youtube" in enabled_modules and "youtube" in selected_geosites:
        selected_geosites.remove("youtube")
    if "discord" in enabled_modules and "discord" in selected_geosites:
        selected_geosites.remove("discord")

    catalog_map = {str(item.get("id")): item for item in load_geosite_catalog() if item.get("id")}
    warp_domains = read_domain_list(RUNTIME_DOMAINS_WARP)
    yt_domains = read_domain_list(RUNTIME_DOMAINS_YOUTUBE) if "youtube" in enabled_modules else []
    dc_domains = read_domain_list(RUNTIME_DOMAINS_DISCORD) if "discord" in enabled_modules else []

    rule_sets: list[dict] = []
    active_rule_tags: list[str] = []
    dns_safe_rule_tags: list[str] = []
    for cid in selected_geosites:
        srs_path = RULESETS_DIR / f"{cid}.srs"
        if srs_path.exists() and srs_path.stat().st_size > 32:
            tag = f"rs-{cid}"
            rule_sets.append({
                "type": "local",
                "tag": tag,
                "format": "binary",
                "path": str(srs_path),
            })
            active_rule_tags.append(tag)
            meta = catalog_map.get(cid) or {}
            # Skip mixed domain+ip_cidr rule-sets in dns.rules to avoid FakeIP matching quirks
            if meta.get("dns_safe", True):
                dns_safe_rule_tags.append(tag)
            else:
                logger.debug("Skipping mixed rule-set '%s' in dns.rules (kept in route.rules)", cid)

    dns_rules: list[dict] = [
        # Keep Russian TLDs on real DNS before FakeIP rules
        {"domain_suffix": RUSSIAN_TLDS, "server": "dns-direct"},
    ]
    route_rules: list[dict] = [
        {"action": "sniff"},
        # Critical anti-loop rule: keep our own binaries (and their DNS queries) outside sing-box TUN
        {
            "process_name": ["usque.exe", "winws2.exe", "tg-ws-proxy.exe", "deno.exe"],
            "outbound": "direct",
        },
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "direct"},
        # Keep Russian TLDs direct
        {"domain_suffix": RUSSIAN_TLDS, "outbound": "direct"},
    ]

    if yt_domains:
        route_rules.append({"domain_suffix": yt_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": yt_domains, "server": "dns-direct"})

    if dc_domains:
        route_rules.append({"domain_suffix": dc_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": dc_domains, "server": "dns-direct"})

    # Always route Telegram web domains (e.g. telegram.org installer downloads, t.me) through WARP
    route_rules.append({
        "domain_suffix": TELEGRAM_DOMAINS,
        "outbound": "warp-out",
    })
    dns_rules.append({
        "domain_suffix": TELEGRAM_DOMAINS,
        "query_type": ["A", "AAAA"],
        "server": "dns-fakeip",
    })

    # Automatic Telegram app routing inside WARP mode
    if "telegram" in enabled_modules:
        # Both Telegram (tg-ws-proxy) and WARP enabled: route only UDP (voice/video calls) through WARP
        route_rules.append({
            "process_name": TELEGRAM_PROCESS_NAMES,
            "network": "udp",
            "outbound": "warp-out",
        })
        route_rules.append({
            "ip_cidr": TELEGRAM_IP_CIDRS,
            "network": "udp",
            "outbound": "warp-out",
        })
        logger.info(
            "sing-box rule: Telegram + WARP -> web domains + UDP calls via warp-out (TCP app stays on tg-ws-proxy)")
    else:
        # WARP only (no local Telegram proxy): route ALL Telegram app traffic (TCP + UDP) through WARP
        route_rules.append({
            "process_name": TELEGRAM_PROCESS_NAMES,
            "outbound": "warp-out",
        })
        route_rules.append({
            "ip_cidr": TELEGRAM_IP_CIDRS,
            "outbound": "warp-out",
        })
        logger.info("sing-box rule: WARP without Telegram proxy -> full Telegram traffic via warp-out")

    if active_rule_tags:
        route_rules.append({"rule_set": active_rule_tags, "outbound": "warp-out"})
    if dns_safe_rule_tags:
        dns_rules.append({"rule_set": dns_safe_rule_tags, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    if warp_domains:
        route_rules.append({"domain_suffix": warp_domains, "outbound": "warp-out"})
        dns_rules.append({"domain_suffix": warp_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    config = {
        "log": {
            "level": "warn",
            "output": str(SINGBOX_LOG_FILE),
            "timestamp": True,
        },
        "dns": {
            "servers": [
                _resolve_direct_doh_server(preferred_provider=dns_provider),
                {
                    "type": "fakeip",
                    "tag": "dns-fakeip",
                    "inet4_range": "198.18.0.0/15",
                },
            ],
            "rules": dns_rules,
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "kalitka-tun",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": False,
                "stack": "gvisor",
            }
        ],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {
                "type": "socks",
                "tag": "warp-out",
                "server": "127.0.0.1",
                "server_port": warp_socks_port,
                "version": "5",
            },
        ],
        "route": {
            "rules": route_rules,
            "rule_set": rule_sets,
            "default_domain_resolver": "dns-direct",
            "auto_detect_interface": True,
            "final": "direct",
        },
    }
    return config


def write_singbox_config(state: dict, enabled_modules: list[str], dns_provider: str | None = None) -> Path:
    cfg = build_singbox_config(state, enabled_modules, dns_provider=dns_provider)
    SINGBOX_CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("Wrote sing-box config to %s", SINGBOX_CONFIG_FILE)
    return SINGBOX_CONFIG_FILE


def validate_singbox_config(config_path: Path = SINGBOX_CONFIG_FILE) -> tuple[bool, str]:
    if not SINGBOX_EXE.exists():
        return False, "sing-box.exe не найден."
    try:
        res = subprocess.run(
            [str(SINGBOX_EXE), "check", "-c", str(config_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            return True, "OK"
        return False, (res.stderr or res.stdout).strip()
    except Exception as exc:
        return False, str(exc)
