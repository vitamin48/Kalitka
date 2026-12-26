from __future__ import annotations

import logging
import shutil
import subprocess

from core.platform_utils import IS_LINUX

logger = logging.getLogger(__name__)

KALITKA_NFT_TABLE = "kalitka"
DEFAULT_NFQ_NUM = 200
DEFAULT_FWMARK = 0x40000000


def render_kalitka_nft_script(qnum: int = DEFAULT_NFQ_NUM, fwmark: int = DEFAULT_FWMARK) -> str:
    """
    Build isolated inet nftables table for nfqws2:
    - Does not touch ufw/docker/system tables
    - Avoids infinite loop via desync fwmark check and kalitka-tun bypass
    - Uses 'queue ... bypass' so traffic continues flowing if nfqws2 stops unexpectedly
    """
    mark_hex = hex(fwmark)
    return (
        f"table inet {KALITKA_NFT_TABLE} {{\n"
        "    chain output {\n"
        "        type filter hook postrouting priority mangle; policy accept;\n"
        '        oifname "lo" return\n'
        '        oifname "kalitka-tun" return\n'
        f"        meta mark and {mark_hex} != 0 return\n"
        f"        tcp dport {{ 80, 443 }} ct original packets <= 15 queue num {qnum} bypass\n"
        f"        udp dport 443 ct original packets <= 15 queue num {qnum} bypass\n"
        "    }\n"
        "    chain input {\n"
        "        type filter hook prerouting priority mangle; policy accept;\n"
        '        iifname "lo" return\n'
        '        iifname "kalitka-tun" return\n'
        f"        tcp sport {{ 80, 443 }} ct reply packets <= 8 queue num {qnum} bypass\n"
        f"        udp sport 443 ct reply packets <= 8 queue num {qnum} bypass\n"
        "    }\n"
        "}\n"
    )


def remove_kalitka_nftables() -> tuple[bool, str]:
    if not IS_LINUX:
        return True, ""
    nft = shutil.which("nft")
    if not nft:
        return False, "Утилита nft не найдена."
    try:
        res = subprocess.run(
            [nft, "delete", "table", "inet", KALITKA_NFT_TABLE],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 or "no such file or directory" in (res.stderr or "").lower():
            return True, f"Таблица nftables inet {KALITKA_NFT_TABLE} удалена."
        err = (res.stderr or res.stdout).strip()
        logger.debug("nft delete table warning: %s", err)
        return False, err
    except Exception as exc:
        logger.debug("remove_kalitka_nftables error: %s", exc)
        return False, str(exc)


def apply_kalitka_nftables(qnum: int = DEFAULT_NFQ_NUM, fwmark: int = DEFAULT_FWMARK) -> tuple[bool, str]:
    if not IS_LINUX:
        return True, ""
    nft = shutil.which("nft")
    if not nft:
        return False, "Утилита nft (пакет nftables) не найдена."

    remove_kalitka_nftables()
    script = render_kalitka_nft_script(qnum=qnum, fwmark=fwmark)
    try:
        res = subprocess.run(
            [nft, "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            timeout=6,
        )
        if res.returncode == 0:
            logger.info("Applied nftables table inet %s (qnum=%d, fwmark=%s)", KALITKA_NFT_TABLE, qnum, hex(fwmark))
            return True, f"Правила nftables (inet {KALITKA_NFT_TABLE}) применены."
        err = (res.stderr or res.stdout).strip()
        logger.error("Failed to apply nftables rules: %s", err)
        return False, f"Ошибка nftables: {err}"
    except Exception as exc:
        logger.exception("apply_kalitka_nftables exception: %s", exc)
        return False, str(exc)


def is_kalitka_nftables_active() -> bool:
    if not IS_LINUX:
        return False
    nft = shutil.which("nft")
    if not nft:
        return False
    try:
        res = subprocess.run(
            [nft, "list", "table", "inet", KALITKA_NFT_TABLE],
            capture_output=True,
            text=True,
            timeout=4,
        )
        return res.returncode == 0
    except Exception:
        return False
