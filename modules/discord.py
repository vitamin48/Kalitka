from __future__ import annotations

import logging
import time
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)


def build_discord_raw_args(domains_file: Path) -> list[str]:
    """Build combined TCP (TLS) + UDP (STUN / Discord Media / voice) winws2 profile for Discord."""
    return [
        # Discord web, gateway, CDN
        "--filter-tcp=443,2053,2083,2087,2096,8443",
        "--filter-l7=tls",
        f"--hostlist={domains_file}",
        "--out-range=-d10",
        "--payload=tls_client_hello",
        "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:ip_autottl=-2,3-20:repeats=6",
        "--lua-desync=multisplit:pos=1,midsld",
        # Discord voice / STUN / media UDP
        "--new",
        "--filter-udp=19294-19344,50000-50100",
        "--filter-l7=discord,stun",
        "--out-range=-d8",
        "--lua-desync=fake:blob=fake_default_quic:repeats=6",
    ]


def check_discord_reachable() -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    try:
        with httpx.Client(
                timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
                trust_env=False,
                follow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        ) as client:
            resp = client.get("https://discord.com/api/v9/gateway")
            ms = (time.perf_counter() - t0) * 1000.0
            ok = resp.status_code in (200, 204, 301, 302)
            logger.info("Discord probe: status=%s ok=%s latency=%.1fms", resp.status_code, ok, ms)
            return ok, ms, ("" if ok else f"HTTP {resp.status_code}")
    except Exception as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        logger.warning("Discord probe failed after %.1fms: %s", ms, exc)
        return False, ms, str(exc)
