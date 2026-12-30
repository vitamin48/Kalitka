from __future__ import annotations

import json
import logging
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any

from config.settings import (
    ALL_TUNNEL_MODES,
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    RULESETS_DIR,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_GEO,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CACHE_DB,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    SINGBOX_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.dns_helper import DOH_PROVIDERS, detect_active_physical_adapter, probe_working_doh_provider
from core.platform_utils import IS_LINUX
from core.updater import GEO_RULESETS, RU_RULESETS, load_geosite_catalog

logger = logging.getLogger(__name__)

if IS_LINUX:
    BYPASS_ALL_PROCESS_NAMES = ["usque", "nfqws2", "tg-ws-proxy", "deno"]
    BYPASS_FULL_VPN_PROCESS_NAMES = ["usque", "deno"]
    TELEGRAM_PROCESS_NAMES = [
        "Telegram",
        "telegram-desktop",
        "ayugram-desktop",
        "AyuGram",
        "Unigram",
        "kotatogram-desktop",
    ]
else:
    BYPASS_ALL_PROCESS_NAMES = ["usque.exe", "winws2.exe", "tg-ws-proxy.exe", "deno.exe"]
    BYPASS_FULL_VPN_PROCESS_NAMES = ["usque.exe", "deno.exe"]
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


def get_or_create_clash_api_secret(state: dict | None = None) -> str:
    st = state if state is not None else load_state()
    existing = str(st.get("geo_clash_api_secret") or "").strip()
    if len(existing) >= 16:
        return existing
    new_secret = secrets.token_hex(16)
    st["geo_clash_api_secret"] = new_secret
    save_state(st)
    return new_secret


def load_geo_outbounds_data() -> dict[str, Any]:
    if not GEO_OUTBOUNDS_FILE.exists():
        return {"outbounds": [], "meta": []}
    try:
        raw = json.loads(GEO_OUTBOUNDS_FILE.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {
                "outbounds": list(raw.get("outbounds") or []),
                "meta": list(raw.get("meta") or []),
            }
    except Exception as exc:
        logger.warning("Failed to load geo_outbounds.json: %s", exc)
    return {"outbounds": [], "meta": []}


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


def _resolve_tunnel_mode(state: dict, enabled_modules: list[str], tunnel_mode: str | None) -> str:
    if tunnel_mode in ALL_TUNNEL_MODES:
        return tunnel_mode
    saved = str(state.get("active_tunnel") or "")
    if saved in ALL_TUNNEL_MODES:
        return saved
    if "geo" in enabled_modules and "warp" not in enabled_modules:
        return "geo"
    if "warp" in enabled_modules:
        return "warp"
    if "geo" in enabled_modules and GEO_OUTBOUNDS_FILE.exists():
        return "geo"
    if WARP_CONFIG_FILE.exists():
        return "warp"
    return "geo"


def _load_geo_outbounds_list() -> tuple[list[dict[str, Any]], list[str]]:
    geo_data = load_geo_outbounds_data()
    geo_outbounds: list[dict[str, Any]] = []
    geo_tags: list[str] = []
    reserved_tags = {"direct", "warp-out", "geo-out", "tunnel-out", "ai-out"}
    for raw_ob in geo_data.get("outbounds") or []:
        if not isinstance(raw_ob, dict):
            continue
        tag = str(raw_ob.get("tag") or "").strip()
        if not tag or tag in reserved_tags:
            continue
        reserved_tags.add(tag)
        clean_ob = dict(raw_ob)
        clean_ob.pop("bind_interface", None)
        geo_outbounds.append(clean_ob)
        geo_tags.append(tag)
    return geo_outbounds, geo_tags


def _append_local_rulesets(
        rule_sets: list[dict],
        ids_with_urls: tuple[tuple[str, str], ...],
        tag_prefix: str,
) -> list[str]:
    tags: list[str] = []
    for cid, _ in ids_with_urls:
        srs_path = RULESETS_DIR / f"{cid}.srs"
        if srs_path.exists() and srs_path.stat().st_size > 32:
            tag = f"{tag_prefix}{cid}"
            rule_sets.append({
                "type": "local",
                "tag": tag,
                "format": "binary",
                "path": str(srs_path),
            })
            tags.append(tag)
    return tags


def _append_selected_rkn_rulesets(
        rule_sets: list[dict],
        selected_geosites: list[str],
        catalog_map: dict[str, dict],
) -> tuple[list[str], list[str]]:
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
    return active_rule_tags, dns_safe_rule_tags


def _append_smart_routing_rules(
        *,
        state: dict,
        enabled_modules: list[str],
        rule_sets: list[dict],
        dns_rules: list[dict],
        route_rules: list[dict],
        ai_outbound_tag: str,
        tunnel_outbound_tag: str,
        has_proxy: bool,
) -> None:
    """Populate Smart Routing (mode Б) rules cleanly for both standalone Subscription and WARP+Subscription combo."""
    yt_all_domains = read_domain_list(RUNTIME_DOMAINS_YOUTUBE)
    dc_domains = read_domain_list(RUNTIME_DOMAINS_DISCORD) if "discord" in enabled_modules else []
    geo_domains = read_domain_list(RUNTIME_DOMAINS_GEO)

    if "youtube" in enabled_modules and yt_all_domains:
        route_rules.append({"domain_suffix": yt_all_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": yt_all_domains, "server": "dns-direct"})
    elif has_proxy and yt_all_domains:
        # Without Zapret 2 YouTube module, route YouTube via tunnel so it works
        route_rules.append({"domain_suffix": yt_all_domains, "network": "udp", "port": 443, "action": "reject"})
        route_rules.append({"domain_suffix": yt_all_domains, "outbound": tunnel_outbound_tag})
        dns_rules.append({"domain_suffix": yt_all_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    if dc_domains:
        route_rules.append({"domain_suffix": dc_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": dc_domains, "server": "dns-direct"})

    if has_proxy:
        geo_rule_tags = _append_local_rulesets(rule_sets, GEO_RULESETS, "rs-geo-")
        if geo_rule_tags:
            route_rules.append({"rule_set": geo_rule_tags, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"rule_set": geo_rule_tags, "outbound": ai_outbound_tag})
            dns_rules.append({"rule_set": geo_rule_tags, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})
        if geo_domains:
            route_rules.append({"domain_suffix": geo_domains, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"domain_suffix": geo_domains, "outbound": ai_outbound_tag})
            dns_rules.append({"domain_suffix": geo_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

        # RKN blocks + Telegram via tunnel_outbound_tag; Russian sites & unblocked foreign sites direct
        route_rules.append({"domain_suffix": TELEGRAM_DOMAINS, "outbound": tunnel_outbound_tag})
        dns_rules.append({"domain_suffix": TELEGRAM_DOMAINS, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})
        route_rules.append({"process_name": TELEGRAM_PROCESS_NAMES, "outbound": tunnel_outbound_tag})
        route_rules.append({"ip_cidr": TELEGRAM_IP_CIDRS, "outbound": tunnel_outbound_tag})

        selected_geosites = list(state.get("warp_geosites") or ["russia_inside"])
        if "youtube" in enabled_modules and "youtube" in selected_geosites:
            selected_geosites.remove("youtube")
        if "discord" in enabled_modules and "discord" in selected_geosites:
            selected_geosites.remove("discord")
        catalog_map = {str(item.get("id")): item for item in load_geosite_catalog() if item.get("id")}
        rkn_rule_tags, rkn_dns_safe_tags = _append_selected_rkn_rulesets(rule_sets, selected_geosites, catalog_map)
        warp_domains = read_domain_list(RUNTIME_DOMAINS_WARP)

        if rkn_rule_tags:
            route_rules.append({"rule_set": rkn_rule_tags, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"rule_set": rkn_rule_tags, "outbound": tunnel_outbound_tag})
        if rkn_dns_safe_tags:
            dns_rules.append({"rule_set": rkn_dns_safe_tags, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

        if warp_domains:
            route_rules.append({"domain_suffix": warp_domains, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"domain_suffix": warp_domains, "outbound": tunnel_outbound_tag})
            dns_rules.append({"domain_suffix": warp_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

        # Direct Russian services, banks, and RU IP ranges (placed below RKN/geoblock rules)
        ru_tags = _append_local_rulesets(rule_sets, RU_RULESETS, "rs-ru-")
        if ru_tags:
            route_rules.append({"rule_set": ru_tags, "outbound": "direct"})
            if "rs-ru-geosite_ru" in ru_tags:
                dns_rules.append({"rule_set": ["rs-ru-geosite_ru"], "server": "dns-direct"})
        route_rules.append({"domain_suffix": RUSSIAN_TLDS, "outbound": "direct"})
        dns_rules.append({"domain_suffix": RUSSIAN_TLDS, "server": "dns-direct"})


def _build_base_config(
        *,
        dns_provider: str | None,
        dns_rules: list[dict],
        route_rules: list[dict],
        rule_sets: list[dict],
        outbounds: list[dict[str, Any]],
        route_final: str,
        experimental: dict[str, Any],
        use_default_interface: bool = True,
) -> dict:
    route_cfg: dict[str, Any] = {
        "rules": route_rules,
        "rule_set": rule_sets,
        "default_domain_resolver": "dns-direct",
        "final": route_final,
    }
    phys = detect_active_physical_adapter() if use_default_interface else None
    if phys and phys.alias:
        route_cfg["default_interface"] = phys.alias
        logger.info("sing-box route.default_interface set to '%s'", phys.alias)
    else:
        route_cfg["auto_detect_interface"] = True
        if use_default_interface:
            logger.info("sing-box physical adapter not detected; falling back to auto_detect_interface=true")

    return {
        "log": {
            "level": "warn",
            "output": str(SINGBOX_LOG_FILE),
            "timestamp": True,
        },
        "experimental": experimental,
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
        "outbounds": outbounds,
        "route": route_cfg,
    }


def _build_warp_config(
        state: dict,
        enabled_modules: list[str],
        dns_provider: str | None,
        use_default_interface: bool = True,
) -> dict:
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
    active_rule_tags, dns_safe_rule_tags = _append_selected_rkn_rulesets(rule_sets, selected_geosites, catalog_map)

    dns_rules: list[dict] = [
        {"domain_suffix": RUSSIAN_TLDS, "server": "dns-direct"},
    ]
    route_rules: list[dict] = [
        {"action": "sniff"},
        # Critical anti-loop rule: keep our own binaries (and their DNS queries) outside sing-box TUN
        {
            "process_name": BYPASS_ALL_PROCESS_NAMES,
            "outbound": "direct",
        },
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "direct"},
        {"domain_suffix": RUSSIAN_TLDS, "outbound": "direct"},
    ]

    if yt_domains:
        route_rules.append({"domain_suffix": yt_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": yt_domains, "server": "dns-direct"})

    if dc_domains:
        route_rules.append({"domain_suffix": dc_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": dc_domains, "server": "dns-direct"})

    route_rules.append({"domain_suffix": TELEGRAM_DOMAINS, "outbound": "warp-out"})
    dns_rules.append({"domain_suffix": TELEGRAM_DOMAINS, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    # Direct Telegram app TCP+UDP (fallback DC1/DC5/calls) through WARP;
    # 127.0.0.1:1443 hits ip_is_private->direct and tg-ws-proxy hits process_name->direct
    route_rules.append({"process_name": TELEGRAM_PROCESS_NAMES, "outbound": "warp-out"})
    route_rules.append({"ip_cidr": TELEGRAM_IP_CIDRS, "outbound": "warp-out"})
    if "telegram" in enabled_modules:
        logger.info("sing-box [warp]: tg-ws-proxy stays direct (DC2/DC4 WS), direct Telegram app -> warp-out")
    else:
        logger.info("sing-box [warp]: no Telegram proxy -> full Telegram traffic via warp-out")

    if active_rule_tags:
        # Drop QUIC (UDP 443) so Instagram/Meta/X fall back to TCP HTTP/2 (avoids usque#151 UDP bug)
        route_rules.append({"rule_set": active_rule_tags, "network": "udp", "port": 443, "action": "reject"})
        route_rules.append({"rule_set": active_rule_tags, "outbound": "warp-out"})
    if dns_safe_rule_tags:
        dns_rules.append({"rule_set": dns_safe_rule_tags, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    if warp_domains:
        route_rules.append({"domain_suffix": warp_domains, "network": "udp", "port": 443, "action": "reject"})
        route_rules.append({"domain_suffix": warp_domains, "outbound": "warp-out"})
        dns_rules.append({"domain_suffix": warp_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    outbounds: list[dict[str, Any]] = [
        {"type": "direct", "tag": "direct"},
        {
            "type": "socks",
            "tag": "warp-out",
            "server": "127.0.0.1",
            "server_port": warp_socks_port,
            "version": "5",
        },
    ]
    experimental: dict[str, Any] = {
        "cache_file": {
            "enabled": True,
            "path": str(SINGBOX_CACHE_DB),
            "store_fakeip": True,
        }
    }
    return _build_base_config(
        dns_provider=dns_provider,
        dns_rules=dns_rules,
        route_rules=route_rules,
        rule_sets=rule_sets,
        outbounds=outbounds,
        route_final="direct",
        experimental=experimental,
        use_default_interface=use_default_interface,
    )


def _build_geo_config(
        state: dict,
        enabled_modules: list[str],
        dns_provider: str | None,
        use_default_interface: bool = True,
) -> dict:
    geo_mode = str(state.get("geo_mode") or "smart")
    if geo_mode not in ("full", "smart", "geo_only"):
        geo_mode = "smart"

    geo_outbounds, geo_tags = _load_geo_outbounds_list()
    rule_sets: list[dict] = []
    dns_rules: list[dict] = []
    route_rules: list[dict] = [{"action": "sniff"}]
    route_final = "direct"

    outbounds: list[dict[str, Any]] = [{"type": "direct", "tag": "direct"}]
    experimental: dict[str, Any] = {
        "cache_file": {
            "enabled": True,
            "path": str(SINGBOX_CACHE_DB),
            "store_fakeip": True,
        }
    }

    if geo_tags:
        outbounds.append({
            "type": "urltest",
            "tag": "geo-out",
            "outbounds": geo_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "10m",
            # Higher tolerance keeps Google/AI sessions sticky on one node instead of bouncing IPs
            "tolerance": 500,
            "idle_timeout": "30m",
        })
        outbounds.extend(geo_outbounds)
        clash_port = int(state.get("geo_clash_api_port") or 9090)
        clash_secret = get_or_create_clash_api_secret(state)
        experimental["clash_api"] = {
            "external_controller": f"127.0.0.1:{clash_port}",
            "secret": clash_secret,
        }

    logger.info("sing-box [geo]: mode=%s nodes=%d", geo_mode, len(geo_tags))

    if geo_mode == "full":
        # Mode A: ALL traffic via subscription VPN (except LAN and helper binaries)
        route_rules.append({"process_name": BYPASS_FULL_VPN_PROCESS_NAMES, "outbound": "direct"})
        route_rules.append({"protocol": "dns", "action": "hijack-dns"})
        route_rules.append({"ip_is_private": True, "outbound": "direct"})
        if geo_tags:
            dns_rules.append({"query_type": ["A", "AAAA"], "server": "dns-fakeip"})
            route_final = "geo-out"
        return _build_base_config(
            dns_provider=dns_provider,
            dns_rules=dns_rules,
            route_rules=route_rules,
            rule_sets=rule_sets,
            outbounds=outbounds,
            route_final=route_final,
            experimental=experimental,
            use_default_interface=use_default_interface,
        )

    # Modes B ("smart") and C ("geo_only") share anti-loop, DNS hijack, private IPs
    route_rules.append({
        "process_name": BYPASS_ALL_PROCESS_NAMES,
        "outbound": "direct",
    })
    route_rules.append({"protocol": "dns", "action": "hijack-dns"})
    route_rules.append({"ip_is_private": True, "outbound": "direct"})

    if geo_mode == "smart":
        _append_smart_routing_rules(
            state=state,
            enabled_modules=enabled_modules,
            rule_sets=rule_sets,
            dns_rules=dns_rules,
            route_rules=route_rules,
            ai_outbound_tag="geo-out",
            tunnel_outbound_tag="geo-out",
            has_proxy=bool(geo_tags),
        )
        return _build_base_config(
            dns_provider=dns_provider,
            dns_rules=dns_rules,
            route_rules=route_rules,
            rule_sets=rule_sets,
            outbounds=outbounds,
            route_final=route_final,
            experimental=experimental,
            use_default_interface=use_default_interface,
        )

    # Mode C ("geo_only")
    yt_all_domains = read_domain_list(RUNTIME_DOMAINS_YOUTUBE)
    dc_domains = read_domain_list(RUNTIME_DOMAINS_DISCORD) if "discord" in enabled_modules else []
    geo_domains = read_domain_list(RUNTIME_DOMAINS_GEO)

    dns_rules.append({"domain_suffix": RUSSIAN_TLDS, "server": "dns-direct"})
    route_rules.append({"domain_suffix": RUSSIAN_TLDS, "outbound": "direct"})

    if "youtube" in enabled_modules and yt_all_domains:
        route_rules.append({"domain_suffix": yt_all_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": yt_all_domains, "server": "dns-direct"})

    if dc_domains:
        route_rules.append({"domain_suffix": dc_domains, "outbound": "direct"})
        dns_rules.append({"domain_suffix": dc_domains, "server": "dns-direct"})

    if geo_tags:
        geo_rule_tags = _append_local_rulesets(rule_sets, GEO_RULESETS, "rs-geo-")
        if geo_rule_tags:
            route_rules.append({"rule_set": geo_rule_tags, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"rule_set": geo_rule_tags, "outbound": "geo-out"})
            dns_rules.append({"rule_set": geo_rule_tags, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})
        if geo_domains:
            route_rules.append({"domain_suffix": geo_domains, "network": "udp", "port": 443, "action": "reject"})
            route_rules.append({"domain_suffix": geo_domains, "outbound": "geo-out"})
            dns_rules.append({"domain_suffix": geo_domains, "query_type": ["A", "AAAA"], "server": "dns-fakeip"})

    return _build_base_config(
        dns_provider=dns_provider,
        dns_rules=dns_rules,
        route_rules=route_rules,
        rule_sets=rule_sets,
        outbounds=outbounds,
        route_final=route_final,
        experimental=experimental,
        use_default_interface=use_default_interface,
    )


def _build_combo_config(
        state: dict,
        enabled_modules: list[str],
        dns_provider: str | None,
        combo_mode: str,
        use_default_interface: bool = True,
) -> dict:
    """
    Build seamless failover sing-box config for WARP + Subscription (always Smart Routing Б):
      - ai-out selector: geo-out -> warp-out (AI/geoblock prefers Subscription while alive)
      - tunnel-out selector: warp-out -> geo-out (warp_geo) OR geo-out -> warp-out (geo_warp)
      - Controlled live by tunnel_watchdog.py via Clash API without restarting kalitka-tun.
    """
    warp_socks_port = int(state.get("warp_socks_port") or 1080)
    geo_outbounds, geo_tags = _load_geo_outbounds_list()
    clash_port = int(state.get("geo_clash_api_port") or 9090)
    clash_secret = get_or_create_clash_api_secret(state)

    outbounds: list[dict[str, Any]] = [
        {"type": "direct", "tag": "direct"},
        {
            "type": "socks",
            "tag": "warp-out",
            "server": "127.0.0.1",
            "server_port": warp_socks_port,
            "version": "5",
        },
    ]

    if geo_tags:
        tunnel_order = ["warp-out", "geo-out"] if combo_mode == "warp_geo" else ["geo-out", "warp-out"]
        urltest_interval = "1h" if combo_mode == "warp_geo" else "10m"
        # sing-box requires urltest interval <= idle_timeout
        urltest_idle_timeout = "2h" if combo_mode == "warp_geo" else "30m"
        outbounds.append({
            "type": "urltest",
            "tag": "geo-out",
            "outbounds": geo_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": urltest_interval,
            "tolerance": 500,
            "idle_timeout": urltest_idle_timeout,
        })
        outbounds.append({
            "type": "selector",
            "tag": "tunnel-out",
            "outbounds": tunnel_order,
            "default": tunnel_order[0],
            "interrupt_exist_connections": True,
        })
        outbounds.append({
            "type": "selector",
            "tag": "ai-out",
            "outbounds": ["geo-out", "warp-out"],
            "default": "geo-out",
            "interrupt_exist_connections": True,
        })
        outbounds.extend(geo_outbounds)
    else:
        # Fallback if geo_outbounds.json is temporarily empty
        outbounds.append({
            "type": "selector",
            "tag": "tunnel-out",
            "outbounds": ["warp-out"],
            "default": "warp-out",
            "interrupt_exist_connections": True,
        })
        outbounds.append({
            "type": "selector",
            "tag": "ai-out",
            "outbounds": ["warp-out"],
            "default": "warp-out",
            "interrupt_exist_connections": True,
        })

    experimental: dict[str, Any] = {
        "cache_file": {
            "enabled": True,
            "path": str(SINGBOX_CACHE_DB),
            "store_fakeip": True,
        },
        "clash_api": {
            "external_controller": f"127.0.0.1:{clash_port}",
            "secret": clash_secret,
        },
    }

    rule_sets: list[dict] = []
    dns_rules: list[dict] = []
    route_rules: list[dict] = [
        {"action": "sniff"},
        {
            "process_name": BYPASS_ALL_PROCESS_NAMES,
            "outbound": "direct",
        },
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "direct"},
    ]

    logger.info("sing-box [%s]: combo Smart Routing (Б), geo_nodes=%d", combo_mode, len(geo_tags))
    _append_smart_routing_rules(
        state=state,
        enabled_modules=enabled_modules,
        rule_sets=rule_sets,
        dns_rules=dns_rules,
        route_rules=route_rules,
        ai_outbound_tag="ai-out",
        tunnel_outbound_tag="tunnel-out",
        has_proxy=True,
    )

    return _build_base_config(
        dns_provider=dns_provider,
        dns_rules=dns_rules,
        route_rules=route_rules,
        rule_sets=rule_sets,
        outbounds=outbounds,
        route_final="direct",
        experimental=experimental,
        use_default_interface=use_default_interface,
    )


def build_singbox_config(
        state: dict,
        enabled_modules: list[str],
        dns_provider: str | None = None,
        tunnel_mode: str | None = None,
        use_default_interface: bool = True,
) -> dict:
    """Build sing-box 1.12+ TUN configuration for WARP, Subscription, or seamless WARP+Subscription combo."""
    mode = _resolve_tunnel_mode(state, enabled_modules, tunnel_mode)
    if mode in COMBO_TUNNEL_MODES:
        return _build_combo_config(state, enabled_modules, dns_provider, mode, use_default_interface)
    if mode == "geo":
        return _build_geo_config(state, enabled_modules, dns_provider, use_default_interface)
    return _build_warp_config(state, enabled_modules, dns_provider, use_default_interface)


def write_singbox_config(
        state: dict,
        enabled_modules: list[str],
        dns_provider: str | None = None,
        tunnel_mode: str | None = None,
        use_default_interface: bool = True,
) -> Path:
    cfg = build_singbox_config(
        state,
        enabled_modules,
        dns_provider=dns_provider,
        tunnel_mode=tunnel_mode,
        use_default_interface=use_default_interface,
    )
    SINGBOX_CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info(
        "Wrote sing-box config (%s, default_if=%s) to %s",
        tunnel_mode or state.get("active_tunnel") or "auto",
        use_default_interface,
        SINGBOX_CONFIG_FILE,
    )
    return SINGBOX_CONFIG_FILE


def validate_singbox_config(config_path: Path = SINGBOX_CONFIG_FILE) -> tuple[bool, str]:
    if not SINGBOX_EXE.exists():
        return False, "sing-box не найден."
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
