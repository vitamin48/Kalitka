from __future__ import annotations

import base64
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import SplitResult, parse_qs, unquote, urlsplit

import httpx

logger = logging.getLogger(__name__)

SUPPORTED_SCHEMES = ("vless://", "trojan://", "ss://", "vmess://", "hysteria2://", "hy2://", "tuic://")

SUPPORTED_SS_METHODS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
}

UNSUPPORTED_TRANSPORTS = {"xhttp", "splithttp", "kcp", "mkcp", "quic"}


@dataclass
class ParsedNode:
    protocol: str
    name: str
    outbound: dict[str, Any]
    source_key: str


@dataclass
class ParseResult:
    nodes: list[ParsedNode] = field(default_factory=list)
    total_links: int = 0
    skipped_unsupported: int = 0
    skipped_invalid: int = 0
    skipped_duplicates: int = 0
    skip_reasons: dict[str, int] = field(default_factory=dict)


def _q1(params: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        vals = params.get(key)
        if vals and vals[0] != "":
            return vals[0].strip()
    return default


def _to_bool(val: str) -> bool:
    return val.strip().lower() in ("1", "true", "yes", "on")


def _clean_name(raw: str, fallback: str) -> str:
    text = unquote(raw or "").strip()
    text = re.sub(r"[\r\n\t\x00-\x1f]+", " ", text).strip()
    if not text:
        return fallback
    return text[:64]


def _b64_decode_padded(raw: str) -> bytes:
    cleaned = "".join(raw.split())
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    return base64.b64decode(cleaned + ("=" * pad), validate=False)


def _maybe_decode_subscription_text(raw_text: str) -> str:
    text = raw_text.strip()
    if not text:
        return ""
    if any(sc in text.lower() for sc in SUPPORTED_SCHEMES):
        return text

    compact = "".join(text.split())
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        try:
            decoded = _b64_decode_padded(compact).decode("utf-8", errors="ignore")
            if any(sc in decoded.lower() for sc in SUPPORTED_SCHEMES):
                return decoded
        except Exception:
            pass
    return text


def _valid_port(port_val: Any) -> int | None:
    try:
        p = int(str(port_val).strip())
        if 1 <= p <= 65535:
            return p
    except (TypeError, ValueError):
        pass
    return None


def _safe_url_port(sp: SplitResult) -> int | None:
    """Safely read SplitResult.port (guards against ValueError on port ranges like 20000-30000)."""
    try:
        return _valid_port(sp.port)
    except ValueError:
        return None


def _split_alpn(val: str) -> list[str]:
    return [p.strip() for p in val.split(",") if p.strip()]


def _build_tls(
        *,
        enabled: bool,
        server_name: str = "",
        insecure: bool = False,
        alpn: str = "",
        fp: str = "",
        reality_pbk: str = "",
        reality_sid: str = "",
) -> dict[str, Any] | None:
    if not enabled:
        return None
    tls: dict[str, Any] = {"enabled": True}
    if server_name:
        tls["server_name"] = server_name
    if insecure:
        tls["insecure"] = True
    alpn_list = _split_alpn(alpn)
    if alpn_list:
        tls["alpn"] = alpn_list
    if reality_pbk:
        tls["reality"] = {
            "enabled": True,
            "public_key": reality_pbk,
            "short_id": reality_sid,
        }
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fp or "chrome",
        }
    elif fp:
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fp,
        }
    return tls


def _build_transport(
        net: str,
        *,
        path: str = "",
        host: str = "",
        service_name: str = "",
) -> tuple[dict[str, Any] | None, str]:
    net_low = (net or "tcp").strip().lower()
    if net_low in ("", "tcp", "raw", "none"):
        return None, ""
    if net_low in UNSUPPORTED_TRANSPORTS:
        return None, f"unsupported_transport:{net_low}"
    if net_low == "ws":
        # Strip optional ?ed= query that sing-box handles separately
        clean_path = path.split("?ed=", 1)[0] if path else "/"
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path
        tr: dict[str, Any] = {"type": "ws", "path": clean_path}
        if host:
            tr["headers"] = {"Host": host}
        return tr, ""
    if net_low == "grpc":
        tr = {"type": "grpc", "service_name": service_name or path.lstrip("/")}
        return tr, ""
    if net_low == "httpupgrade":
        clean_path = path or "/"
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path
        tr = {"type": "httpupgrade", "path": clean_path}
        if host:
            tr["host"] = host
        return tr, ""
    if net_low in ("h2", "http"):
        clean_path = path or "/"
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path
        tr = {"type": "http", "path": clean_path}
        if host:
            tr["host"] = [h.strip() for h in host.split(",") if h.strip()]
        return tr, ""
    return None, f"unsupported_transport:{net_low}"


def _parse_vless(uri: str) -> tuple[ParsedNode | None, str]:
    sp = urlsplit(uri)
    host = sp.hostname or ""
    port = _safe_url_port(sp)
    uuid = unquote(sp.username or "").strip()
    if not host or port is None or not uuid:
        return None, "invalid_vless"

    params = parse_qs(sp.query, keep_blank_values=True)
    net = _q1(params, "type", "net", default="tcp").lower()
    if net == "tcp" and _q1(params, "headerType", "header_type").lower() == "http":
        return None, "unsupported_transport:tcp_http"

    transport, tr_err = _build_transport(
        net,
        path=_q1(params, "path"),
        host=_q1(params, "host"),
        service_name=_q1(params, "serviceName", "service_name"),
    )
    if tr_err:
        return None, tr_err

    security = _q1(params, "security", default="none").lower()
    sni = _q1(params, "sni", "peer") or _q1(params, "host") or host
    insecure = _to_bool(_q1(params, "allowInsecure", "insecure"))
    alpn = _q1(params, "alpn")
    fp = _q1(params, "fp")
    pbk = _q1(params, "pbk")
    sid = _q1(params, "sid")

    if security == "reality":
        if not pbk:
            return None, "invalid_reality_no_pbk"
        tls = _build_tls(
            enabled=True,
            server_name=sni,
            insecure=insecure,
            alpn=alpn,
            fp=fp or "chrome",
            reality_pbk=pbk,
            reality_sid=sid,
        )
    elif security in ("tls", "xtls"):
        tls = _build_tls(enabled=True, server_name=sni, insecure=insecure, alpn=alpn, fp=fp)
    else:
        tls = None

    outbound: dict[str, Any] = {
        "type": "vless",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "packet_encoding": "xudp",
    }
    flow = _q1(params, "flow")
    if flow and transport is None:
        flow_low = flow.lower()
        # sing-box supports only xtls-rprx-vision (normalize xray's -udp443 suffix)
        if flow_low in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
            outbound["flow"] = "xtls-rprx-vision"
        else:
            logger.debug("Skipping unsupported VLESS flow '%s' for %s:%s", flow, host, port)
    if tls:
        outbound["tls"] = tls
    if transport:
        outbound["transport"] = transport

    name = _clean_name(sp.fragment, f"VLESS {host}:{port}")
    key = f"vless|{host}:{port}|{uuid}|{net}|{security}|{pbk}"
    return ParsedNode(protocol="vless", name=name, outbound=outbound, source_key=key), ""


def _parse_trojan(uri: str) -> tuple[ParsedNode | None, str]:
    sp = urlsplit(uri)
    host = sp.hostname or ""
    port = _safe_url_port(sp)
    password = unquote(sp.username or "").strip()
    if not host or port is None or not password:
        return None, "invalid_trojan"

    params = parse_qs(sp.query, keep_blank_values=True)
    net = _q1(params, "type", "net", default="tcp").lower()
    transport, tr_err = _build_transport(
        net,
        path=_q1(params, "path"),
        host=_q1(params, "host"),
        service_name=_q1(params, "serviceName", "service_name"),
    )
    if tr_err:
        return None, tr_err

    security = _q1(params, "security", default="tls").lower()
    sni = _q1(params, "sni", "peer") or host
    tls = None
    if security != "none":
        tls = _build_tls(
            enabled=True,
            server_name=sni,
            insecure=_to_bool(_q1(params, "allowInsecure", "insecure")),
            alpn=_q1(params, "alpn"),
            fp=_q1(params, "fp"),
            reality_pbk=_q1(params, "pbk") if security == "reality" else "",
            reality_sid=_q1(params, "sid") if security == "reality" else "",
        )

    outbound: dict[str, Any] = {
        "type": "trojan",
        "server": host,
        "server_port": port,
        "password": password,
    }
    if tls:
        outbound["tls"] = tls
    if transport:
        outbound["transport"] = transport

    name = _clean_name(sp.fragment, f"Trojan {host}:{port}")
    key = f"trojan|{host}:{port}|{password}|{net}"
    return ParsedNode(protocol="trojan", name=name, outbound=outbound, source_key=key), ""


def _parse_ss(uri: str) -> tuple[ParsedNode | None, str]:
    body = uri[5:]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)

    params = parse_qs(query, keep_blank_values=True)
    if _q1(params, "plugin"):
        return None, "unsupported_ss_plugin"

    host = ""
    port: int | None = None
    method = ""
    password = ""

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        sp = urlsplit(f"ss://{hostport}")
        host = sp.hostname or ""
        port = _safe_url_port(sp)
        raw_user = unquote(userinfo)
        if ":" in raw_user:
            method, password = raw_user.split(":", 1)
        else:
            try:
                decoded = _b64_decode_padded(raw_user).decode("utf-8")
                if ":" in decoded:
                    method, password = decoded.split(":", 1)
            except Exception:
                return None, "invalid_ss"
    else:
        try:
            decoded = _b64_decode_padded(body).decode("utf-8")
        except Exception:
            return None, "invalid_ss"
        if "@" not in decoded:
            return None, "invalid_ss"
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None, "invalid_ss"
        method, password = userinfo.split(":", 1)
        sp = urlsplit(f"ss://{hostport}")
        host = sp.hostname or ""
        port = _safe_url_port(sp)

    method = method.strip().lower()
    if not host or port is None or not method or not password:
        return None, "invalid_ss"
    if method not in SUPPORTED_SS_METHODS:
        return None, f"unsupported_ss_method:{method}"

    outbound: dict[str, Any] = {
        "type": "shadowsocks",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }
    name = _clean_name(frag, f"SS {host}:{port}")
    key = f"ss|{host}:{port}|{method}|{password}"
    return ParsedNode(protocol="ss", name=name, outbound=outbound, source_key=key), ""


def _parse_vmess(uri: str) -> tuple[ParsedNode | None, str]:
    payload = uri[8:].strip()
    if "#" in payload:
        payload = payload.split("#", 1)[0]
    try:
        raw_json = _b64_decode_padded(payload).decode("utf-8")
        data = json.loads(raw_json)
    except Exception:
        return None, "invalid_vmess"

    if not isinstance(data, dict):
        return None, "invalid_vmess"

    host = str(data.get("add") or "").strip()
    port = _valid_port(data.get("port"))
    uuid = str(data.get("id") or "").strip()
    if not host or port is None or not uuid:
        return None, "invalid_vmess"

    net = str(data.get("net") or "tcp").strip().lower()
    if net == "tcp" and str(data.get("type") or "").strip().lower() == "http":
        return None, "unsupported_transport:tcp_http"

    transport, tr_err = _build_transport(
        net,
        path=str(data.get("path") or ""),
        host=str(data.get("host") or ""),
        service_name=str(data.get("path") or ""),
    )
    if tr_err:
        return None, tr_err

    tls_flag = str(data.get("tls") or "").strip().lower()
    tls = None
    if tls_flag == "tls":
        sni = str(data.get("sni") or data.get("host") or host).strip()
        tls = _build_tls(
            enabled=True,
            server_name=sni,
            insecure=_to_bool(str(data.get("allowInsecure") or "")),
            alpn=str(data.get("alpn") or ""),
            fp=str(data.get("fp") or ""),
        )

    security = str(data.get("scy") or "auto").strip().lower() or "auto"
    if security not in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"):
        security = "auto"

    try:
        alter_id = max(0, int(data.get("aid") or 0))
    except (TypeError, ValueError):
        alter_id = 0

    outbound: dict[str, Any] = {
        "type": "vmess",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": security,
        "alter_id": alter_id,
    }
    if tls:
        outbound["tls"] = tls
    if transport:
        outbound["transport"] = transport

    name = _clean_name(str(data.get("ps") or ""), f"VMess {host}:{port}")
    key = f"vmess|{host}:{port}|{uuid}|{net}"
    return ParsedNode(protocol="vmess", name=name, outbound=outbound, source_key=key), ""


def _parse_hysteria2(uri: str) -> tuple[ParsedNode | None, str]:
    normalized = "https://" + uri.split("://", 1)[1]
    sp = urlsplit(normalized)
    host = sp.hostname or ""
    port = _safe_url_port(sp)
    password = unquote(sp.username or "")
    if sp.password:
        password = f"{password}:{unquote(sp.password)}"
    password = password.strip()
    if not host or port is None or not password:
        return None, "invalid_hy2"

    params = parse_qs(sp.query, keep_blank_values=True)
    sni = _q1(params, "sni", "peer") or host
    tls = _build_tls(
        enabled=True,
        server_name=sni,
        insecure=_to_bool(_q1(params, "insecure", "allowInsecure")),
        alpn=_q1(params, "alpn"),
    )

    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls,
    }
    obfs_type = _q1(params, "obfs").lower()
    obfs_pw = _q1(params, "obfs-password")
    if obfs_type == "salamander" and obfs_pw:
        outbound["obfs"] = {"type": "salamander", "password": obfs_pw}

    name = _clean_name(sp.fragment, f"Hy2 {host}:{port}")
    key = f"hy2|{host}:{port}|{password}"
    return ParsedNode(protocol="hysteria2", name=name, outbound=outbound, source_key=key), ""


def _parse_tuic(uri: str) -> tuple[ParsedNode | None, str]:
    sp = urlsplit(uri)
    host = sp.hostname or ""
    port = _safe_url_port(sp)
    uuid = unquote(sp.username or "").strip()
    password = unquote(sp.password or "").strip()
    if not host or port is None or not uuid:
        return None, "invalid_tuic"

    params = parse_qs(sp.query, keep_blank_values=True)
    sni = _q1(params, "sni", "peer") or host
    tls = _build_tls(
        enabled=True,
        server_name=sni,
        insecure=_to_bool(_q1(params, "allow_insecure", "allowInsecure", "insecure")),
        alpn=_q1(params, "alpn") or "h3",
    )

    outbound: dict[str, Any] = {
        "type": "tuic",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "password": password,
        "congestion_control": _q1(params, "congestion_control", default="bbr"),
        "udp_relay_mode": _q1(params, "udp_relay_mode", default="native"),
        "tls": tls,
    }

    name = _clean_name(sp.fragment, f"TUIC {host}:{port}")
    key = f"tuic|{host}:{port}|{uuid}"
    return ParsedNode(protocol="tuic", name=name, outbound=outbound, source_key=key), ""


def parse_proxy_uri(uri: str) -> tuple[ParsedNode | None, str]:
    line = uri.strip()
    low = line.lower()
    if low.startswith("vless://"):
        return _parse_vless(line)
    if low.startswith("trojan://"):
        return _parse_trojan(line)
    if low.startswith("ss://"):
        return _parse_ss(line)
    if low.startswith("vmess://"):
        return _parse_vmess(line)
    if low.startswith(("hysteria2://", "hy2://")):
        return _parse_hysteria2(line)
    if low.startswith("tuic://"):
        return _parse_tuic(line)
    return None, "unsupported_scheme"


def parse_subscription_content(raw_text: str) -> ParseResult:
    decoded = _maybe_decode_subscription_text(raw_text)
    result = ParseResult()
    seen: set[str] = set()
    reasons: Counter[str] = Counter()

    for raw_line in decoded.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.lower().startswith(SUPPORTED_SCHEMES):
            continue
        result.total_links += 1
        try:
            node, err = parse_proxy_uri(line)
        except Exception as exc:
            logger.debug("Unexpected error parsing proxy URI: %s", exc)
            node, err = None, "invalid_exception"
        if node is None:
            if err.startswith("unsupported_"):
                result.skipped_unsupported += 1
            else:
                result.skipped_invalid += 1
            reasons[err or "unknown"] += 1
            continue
        if node.source_key in seen:
            result.skipped_duplicates += 1
            continue
        seen.add(node.source_key)
        result.nodes.append(node)

    result.skip_reasons = dict(reasons)
    return result


def fetch_subscription_text(url: str, timeout_sec: float = 20.0) -> str:
    headers = {
        "User-Agent": "Happ/1.0 sing-box/1.12",
        "Accept": "*/*",
    }
    with httpx.Client(timeout=timeout_sec, trust_env=False, follow_redirects=True, headers=headers) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.text


def load_and_parse_geo_sources(sub_url: str, manual_links: list[str]) -> tuple[ParseResult, str]:
    """Fetch subscription URL (if provided), combine with manual proxy links, and parse all."""
    chunks: list[str] = []
    error_note = ""

    clean_url = (sub_url or "").strip()
    if clean_url:
        try:
            text = fetch_subscription_text(clean_url)
            if text.strip():
                chunks.append(text)
            else:
                error_note = "Подписка вернула пустой ответ."
        except Exception as exc:
            logger.warning("Failed to fetch subscription URL: %s", exc)
            error_note = f"Ошибка скачивания подписки: {exc}"

    if manual_links:
        chunks.append("\n".join(str(x).strip() for x in manual_links if str(x).strip()))

    if not chunks:
        return ParseResult(), (error_note or "Источники подписки и ручные ключи не заданы.")

    parsed = parse_subscription_content("\n".join(chunks))
    return parsed, error_note
