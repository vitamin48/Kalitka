from __future__ import annotations

from pathlib import Path


def build_youtube_raw_args(state: dict, domains_file: Path) -> list[str]:
    """Return winws2 profile arguments strictly for YouTube."""
    raw_args = state.get("custom_raw_args") or []
    if raw_args:
        return [tok.replace("{HOSTLIST}", str(domains_file)) for tok in raw_args]

    tcp_args = state.get("custom_tcp_args") or []
    udp_args = state.get("custom_udp_args") or []
    if not tcp_args:
        return []

    args: list[str] = [
        "--filter-tcp=443",
        "--filter-l7=tls",
        f"--hostlist={domains_file}",
        *tcp_args,
    ]
    if udp_args:
        args.extend([
            "--new",
            "--filter-udp=443",
            "--filter-l7=quic",
            f"--hostlist={domains_file}",
            *udp_args,
        ])
    return args
