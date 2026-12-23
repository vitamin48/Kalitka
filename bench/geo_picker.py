from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from rich.table import Table

from config.settings import APP_DIR, GEO_OUTBOUNDS_FILE, SINGBOX_EXE, ensure_app_dirs, load_state, save_state
from core.dns_helper import detect_active_physical_adapter
from modules.subscription import ParseResult, ParsedNode, load_and_parse_geo_sources

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)

DEFAULT_BLACKLIST_COUNTRIES = {"RU", "BY", "CN", "IR", "HK", "UA"}
PING_TIMEOUT_SEC = 5.0
GEO_CHECK_TIMEOUT_SEC = 7.0
SPEED_TIMEOUT_SEC = 10.0
SPEED_TARGET_BYTES = 1_000_000
MIN_SPEED_MBPS = 0.5
MIN_SPEED_BYTES = 100_000
TOP_GEO_NODES = 15
CHUNK_SIZE = 80
MAX_WORKERS = 16


@dataclass
class GeoNodeResult:
    node: ParsedNode
    temp_tag: str
    port: int
    ping_ok: bool = False
    ping_ms: float = 0.0
    country: str = ""
    geo_ok: bool = False
    geo_reason: str = ""
    speed_ok: bool = False
    speed_mbps: float = 0.0
    speed_bytes: int = 0


def _find_free_ports(count: int, start_port: int = 20100) -> list[int]:
    ports: list[int] = []
    for p in range(start_port, 60000):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", p))
                ports.append(p)
        except OSError:
            continue
        if len(ports) >= count:
            break
    return ports


def _wait_port(port: int, timeout_sec: float = 5.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _write_temp_config(
        nodes: list[ParsedNode],
        ports: list[int],
        bind_interface: str | None,
        cfg_path: Path,
) -> list[tuple[ParsedNode, str, int]]:
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = [{"type": "direct", "tag": "direct"}]
    rules: list[dict[str, Any]] = []
    mapped: list[tuple[ParsedNode, str, int]] = []

    for idx, (node, port) in enumerate(zip(nodes, ports), start=1):
        in_tag = f"in-{idx:03d}"
        out_tag = f"probe-{idx:03d}"
        ob = dict(node.outbound)
        ob["tag"] = out_tag
        if bind_interface:
            ob["bind_interface"] = bind_interface
        inbounds.append({
            "type": "socks",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port,
        })
        outbounds.append(ob)
        rules.append({"inbound": [in_tag], "outbound": out_tag})
        mapped.append((node, out_tag, port))

    cfg = {
        "log": {"level": "error"},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-direct", "server": "8.8.8.8", "server_port": 443, "path": "/dns-query"}
            ],
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "default_domain_resolver": "dns-direct",
            "final": "direct",
        },
    }
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return mapped


def _check_and_prune_temp_nodes(
        nodes: list[ParsedNode],
        ports: list[int],
        bind_interface: str | None,
        cfg_path: Path,
) -> tuple[list[tuple[ParsedNode, str, int]], int]:
    """Validate temp sing-box config and drop individual broken outbounds if any."""
    active_nodes = list(nodes)
    active_ports = list(ports)
    dropped = 0
    max_attempts = min(20, len(active_nodes))
    use_bind = bind_interface

    for _ in range(max_attempts + 1):
        if not active_nodes:
            return [], dropped
        mapped = _write_temp_config(active_nodes, active_ports, use_bind, cfg_path)
        res = subprocess.run(
            [str(SINGBOX_EXE), "check", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            return mapped, dropped

        err = (res.stderr or res.stdout).strip()
        if use_bind and "bind_interface" in err.lower():
            logger.warning("bind_interface rejected by sing-box check; retrying without it: %s", err)
            use_bind = None
            continue

        # Try to extract failing outbound index (outbounds[0] is direct, outbounds[1..] map to active_nodes)
        m = re.search(r"outbounds\[(\d+)\]", err)
        if m:
            ob_idx = int(m.group(1))
            node_idx = ob_idx - 1
            if 0 <= node_idx < len(active_nodes):
                bad = active_nodes.pop(node_idx)
                active_ports.pop(node_idx)
                dropped += 1
                logger.debug("Pruned invalid node '%s' (%s): %s", bad.name, bad.protocol, err[:200])
                continue

        logger.warning("Temp sing-box check failed unexpectedly: %s", err[:300])
        break

    return [], dropped


def _probe_ping(item: GeoNodeResult) -> GeoNodeResult:
    proxy_url = f"socks5://127.0.0.1:{item.port}"
    t0 = time.perf_counter()
    try:
        with httpx.Client(
                proxy=proxy_url,
                timeout=httpx.Timeout(PING_TIMEOUT_SEC),
                trust_env=False,
                follow_redirects=False,
        ) as client:
            resp = client.get("https://www.gstatic.com/generate_204")
            if resp.status_code in (200, 204):
                item.ping_ok = True
                item.ping_ms = (time.perf_counter() - t0) * 1000.0
    except Exception:
        item.ping_ok = False
    return item


def _has_google_captcha_or_block(url_low: str, body_low: str) -> str:
    if "/sorry/" in url_low or "captcha-form" in body_low or "g-recaptcha" in body_low:
        return "капча /sorry/"
    if "unusual traffic" in body_low or "подозрительный трафик" in body_low:
        return "капча (подозрительный трафик)"
    if "available_regions" in url_low or "unsupported" in url_low or "not available in your country" in body_low:
        return "регион не поддерживается"
    return ""


def _probe_geoblock(item: GeoNodeResult, blacklist: set[str]) -> GeoNodeResult:
    proxy_url = f"socks5://127.0.0.1:{item.port}"
    try:
        with httpx.Client(
                proxy=proxy_url,
                timeout=httpx.Timeout(GEO_CHECK_TIMEOUT_SEC),
                trust_env=False,
                follow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        ) as client:
            # 1) Country check via Cloudflare trace
            tr = client.get("https://cloudflare.com/cdn-cgi/trace")
            loc = ""
            if tr.status_code == 200:
                for line in tr.text.splitlines():
                    if line.startswith("loc="):
                        loc = line.split("=", 1)[1].strip().upper()
                        break
            if not loc:
                item.geo_reason = "не определена страна"
                return item
            item.country = loc
            if loc in blacklist:
                item.geo_reason = f"чёрный список ({loc})"
                return item

            # 2) Clean region check against Google AI / Gemini API endpoint
            api_resp = client.get("https://generativelanguage.googleapis.com/v1beta/models?key=test")
            body_low = (api_resp.text or "").lower()
            if api_resp.status_code == 451 or "user location is not supported" in body_low:
                item.geo_reason = f"AI Studio геоблок ({loc})"
                return item
            if api_resp.status_code not in (200, 400, 401, 403):
                item.geo_reason = f"AI API HTTP {api_resp.status_code} ({loc})"
                return item

            # 3) Reachability + region check on aistudio.google.com
            st_resp = client.get("https://aistudio.google.com/")
            st_reason = _has_google_captcha_or_block(str(st_resp.url).lower(), (st_resp.text or "")[:16384].lower())
            if st_reason:
                item.geo_reason = f"AI Studio {st_reason} ({loc})"
                return item

            # 4) Strict /sorry/ captcha & geoblock check on gemini.google.com (filters dirty shared IPs)
            gm_resp = client.get("https://gemini.google.com/")
            gm_reason = _has_google_captcha_or_block(str(gm_resp.url).lower(), (gm_resp.text or "")[:16384].lower())
            if gm_reason:
                item.geo_reason = f"Gemini {gm_reason} ({loc})"
                return item

            item.geo_ok = True
            item.geo_reason = "OK"
            return item
    except Exception as exc:
        item.geo_reason = f"ошибка ({type(exc).__name__})"
        return item


def _probe_speed(item: GeoNodeResult) -> GeoNodeResult:
    proxy_url = f"socks5://127.0.0.1:{item.port}"
    urls = (
        f"https://speed.cloudflare.com/__down?bytes={SPEED_TARGET_BYTES}",
        "https://proof.ovh.net/files/1Mb.dat",
    )
    for url in urls:
        total = 0
        t0 = time.perf_counter()
        try:
            with httpx.Client(
                    proxy=proxy_url,
                    timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
                    trust_env=False,
                    follow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0"},
            ) as client:
                with client.stream("GET", url) as resp:
                    if resp.status_code not in (200, 206):
                        continue
                    for chunk in resp.iter_bytes(chunk_size=32768):
                        total += len(chunk)
                        if total >= SPEED_TARGET_BYTES or (time.perf_counter() - t0) >= SPEED_TIMEOUT_SEC:
                            break
            elapsed = max(time.perf_counter() - t0, 0.001)
            mbps = (total * 8.0) / (elapsed * 1_000_000.0)
            item.speed_bytes = total
            item.speed_mbps = round(mbps, 2)
            item.speed_ok = total >= MIN_SPEED_BYTES and mbps >= MIN_SPEED_MBPS
            return item
        except Exception:
            if total >= MIN_SPEED_BYTES:
                elapsed = max(time.perf_counter() - t0, 0.001)
                mbps = (total * 8.0) / (elapsed * 1_000_000.0)
                item.speed_bytes = total
                item.speed_mbps = round(mbps, 2)
                item.speed_ok = mbps >= MIN_SPEED_MBPS
                return item
    return item


def _stop_temp_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def _save_geo_outbounds_atomic(winners: list[GeoNodeResult]) -> None:
    ensure_app_dirs()
    outbounds: list[dict[str, Any]] = []
    meta: list[dict[str, Any]] = []

    for idx, res in enumerate(winners, start=1):
        tag = f"geo-{idx:02d}"
        ob = dict(res.node.outbound)
        ob["tag"] = tag
        ob.pop("bind_interface", None)
        outbounds.append(ob)
        meta.append({
            "tag": tag,
            "name": res.node.name,
            "protocol": res.node.protocol,
            "country": res.country,
            "ping_ms": round(res.ping_ms, 0),
            "speed_mbps": res.speed_mbps,
        })

    payload = json.dumps({"outbounds": outbounds, "meta": meta}, ensure_ascii=False, indent=2)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(APP_DIR),
                prefix="geo_out_",
                suffix=".tmp",
                delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, GEO_OUTBOUNDS_FILE)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _print_parse_summary(parsed: ParseResult, console: Console | None) -> None:
    msg = (
        f"Найдено ссылок: {parsed.total_links} | Распарсено: {len(parsed.nodes)} | "
        f"Пропущено (неподдерживаемый): {parsed.skipped_unsupported} | "
        f"Битые: {parsed.skipped_invalid} | Дубли: {parsed.skipped_duplicates}"
    )
    logger.info("Geo subscription parse: %s | reasons=%s", msg, parsed.skip_reasons)
    if console:
        console.print(f"[cyan][*][/cyan] {msg}")
        if parsed.skip_reasons:
            details = ", ".join(f"{k}={v}" for k, v in list(parsed.skip_reasons.items())[:6])
            console.print(f"    [dim]Причины пропуска: {details}[/dim]")


def run_geo_picker(
        sub_url: str | None = None,
        manual_links: list[str] | None = None,
        console: Console | None = None,
        save_on_success: bool = True,
) -> tuple[bool, list[GeoNodeResult], str]:
    """
    Download & parse subscription/keys, then run 3-stage parallel filtering inside temporary sing-box instances:
      1) Ping (generate_204, timeout 5s)
      2) Geoblock (country not in blacklist + Google AI Studio / Gemini /sorry/ captcha check)
      3) Download speed (~1 MB)
    Saves top-15 winners atomically to geo_outbounds.json.
    """
    if not SINGBOX_EXE.exists():
        return False, [], "sing-box.exe не найден."

    state = load_state()
    url = str(state.get("geo_sub_url") or "") if sub_url is None else sub_url
    manual = list(state.get("geo_manual_links") or []) if manual_links is None else manual_links
    blacklist = {str(c).upper() for c in (state.get("geo_blacklist_countries") or DEFAULT_BLACKLIST_COUNTRIES)}

    if console:
        console.print("\n[cyan][*] Загружаю и разбираю источники подписки...[/cyan]")

    parsed, fetch_err = load_and_parse_geo_sources(url, manual)
    if fetch_err and console:
        console.print(f"[yellow][!] {fetch_err}[/yellow]")
    _print_parse_summary(parsed, console)

    if not parsed.nodes:
        return False, [], fetch_err or "Не найдено ни одного поддерживаемого сервера."

    adapter = detect_active_physical_adapter()
    bind_if = adapter.alias if adapter else None
    if bind_if:
        logger.info("Geo probe bound to physical adapter '%s' to bypass kalitka-tun", bind_if)

    base_tmp = APP_DIR / "_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="geo_probe_", dir=str(base_tmp)))

    all_winners: list[GeoNodeResult] = []
    total_ping_ok = 0
    total_geo_ok = 0
    total_pruned = 0

    try:
        chunks = [parsed.nodes[i:i + CHUNK_SIZE] for i in range(0, len(parsed.nodes), CHUNK_SIZE)]
        if console and len(chunks) > 1:
            console.print(
                f"[dim]Для стабильности проверки {len(parsed.nodes)} узлов разбиты на {len(chunks)} групп(ы) по {CHUNK_SIZE} шт.[/dim]"
            )

        for c_idx, chunk in enumerate(chunks, start=1):
            if console and len(chunks) > 1:
                console.print(
                    f"\n[bold white]--- Группа проверки {c_idx}/{len(chunks)} ({len(chunk)} из {len(parsed.nodes)} узлов) ---[/bold white]"
                )

            ports = _find_free_ports(len(chunk), start_port=20100)
            if len(ports) < len(chunk):
                logger.warning("Could only allocate %d free local ports for chunk of %d", len(ports), len(chunk))
                chunk = chunk[:len(ports)]

            cfg_path = tmp_dir / f"probe_{c_idx}.json"
            mapped, pruned = _check_and_prune_temp_nodes(chunk, ports, bind_if, cfg_path)
            total_pruned += pruned
            if pruned and console:
                console.print(f"  [dim]Отброшено несовместимых с sing-box узлов: {pruned}[/dim]")
            if not mapped:
                continue

            proc = subprocess.Popen(
                [str(SINGBOX_EXE), "run", "-c", str(cfg_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                if not _wait_port(mapped[0][2], timeout_sec=5.0):
                    if proc.poll() is not None:
                        logger.warning("Temp sing-box exited immediately (rc=%s)", proc.returncode)
                        if console:
                            console.print(f"  [red][!] Временный sing-box завершился с кодом {proc.returncode}[/red]")
                        continue
                time.sleep(0.3)

                items = [GeoNodeResult(node=n, temp_tag=t, port=p) for n, t, p in mapped]

                # Stage 1: Ping (alive check, 5s timeout)
                ping_ok_items: list[GeoNodeResult] = []
                done_cnt = 0
                lock = threading.Lock()
                if console:
                    console.print(
                        f"\n[cyan]Этап 1/3: Пинг {len(items)} узлов (таймаут {int(PING_TIMEOUT_SEC)} с, {min(MAX_WORKERS, len(items))} потоков)...[/cyan]"
                    )
                with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(items))) as pool:
                    futures = [pool.submit(_probe_ping, it) for it in items]
                    for fut in as_completed(futures):
                        res = fut.result()
                        with lock:
                            done_cnt += 1
                            if res.ping_ok:
                                ping_ok_items.append(res)
                            if console and (done_cnt == len(items) or done_cnt % 5 == 0 or res.ping_ok):
                                console.print(
                                    f"  [dim][{done_cnt}/{len(items)}][/dim] "
                                    + (
                                        f"[green]OK[/green] {res.ping_ms:.0f} мс — {res.node.protocol} | {res.node.name}"
                                        if res.ping_ok
                                        else f"[dim]нет ответа[/dim] — {res.node.name}"
                                    )
                                )
                total_ping_ok += len(ping_ok_items)
                if console:
                    console.print(
                        f"[bold]Итого Этап 1:[/bold] живых [green]{len(ping_ok_items)}[/green] из {len(items)}."
                    )
                if not ping_ok_items:
                    continue

                # Stage 2: Geoblock (country + Google AI Studio + Gemini /sorry/ captcha)
                geo_ok_items: list[GeoNodeResult] = []
                done_cnt = 0
                if console:
                    console.print(
                        f"\n[cyan]Этап 2/3: Проверка геоблока, AI Studio и капчи Gemini ({len(ping_ok_items)} узлов, "
                        f"исключаем {', '.join(sorted(blacklist))})...[/cyan]"
                    )
                with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(ping_ok_items))) as pool:
                    futures = [pool.submit(_probe_geoblock, it, blacklist) for it in ping_ok_items]
                    for fut in as_completed(futures):
                        res = fut.result()
                        with lock:
                            done_cnt += 1
                            if res.geo_ok:
                                geo_ok_items.append(res)
                            if console:
                                c_label = res.country or "??"
                                console.print(
                                    f"  [dim][{done_cnt}/{len(ping_ok_items)}][/dim] "
                                    + (
                                        f"[green]OK[/green] [{c_label}] {res.ping_ms:.0f} мс — {res.node.name}"
                                        if res.geo_ok
                                        else f"[yellow]отсев[/yellow] [{c_label}] {res.geo_reason} — {res.node.name}"
                                    )
                                )
                total_geo_ok += len(geo_ok_items)
                if console:
                    console.print(
                        f"[bold]Итого Этап 2:[/bold] прошли геоблок и капчу [green]{len(geo_ok_items)}[/green] из {len(ping_ok_items)}."
                    )
                if not geo_ok_items:
                    continue

                # Stage 3: Download speed (~1 MB)
                speed_ok_items: list[GeoNodeResult] = []
                done_cnt = 0
                if console:
                    console.print(
                        f"\n[cyan]Этап 3/3: Замер скорости загрузки (~1 МБ, {len(geo_ok_items)} узлов)...[/cyan]"
                    )
                with ThreadPoolExecutor(max_workers=min(8, len(geo_ok_items))) as pool:
                    futures = [pool.submit(_probe_speed, it) for it in geo_ok_items]
                    for fut in as_completed(futures):
                        res = fut.result()
                        with lock:
                            done_cnt += 1
                            if res.speed_ok:
                                speed_ok_items.append(res)
                            if console:
                                console.print(
                                    f"  [dim][{done_cnt}/{len(geo_ok_items)}][/dim] "
                                    + (
                                        f"[green]OK[/green] [{res.country}] [bold green]{res.speed_mbps:.2f} Мбит/с[/bold green] ({res.ping_ms:.0f} мс) — {res.node.name}"
                                        if res.speed_ok
                                        else f"[dim]медленно/обрыв[/dim] [{res.country}] {res.speed_mbps:.2f} Мбит/с — {res.node.name}"
                                    )
                                )
                all_winners.extend(speed_ok_items)
            finally:
                _stop_temp_proc(proc)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            if base_tmp.exists() and not any(base_tmp.iterdir()):
                base_tmp.rmdir()
        except Exception:
            pass

    all_winners.sort(key=lambda r: (r.speed_mbps, -r.ping_ms), reverse=True)
    top = all_winners[:TOP_GEO_NODES]

    logger.info(
        "Geo filter done: parsed=%d pruned=%d ping_ok=%d geo_ok=%d speed_ok=%d saved_top=%d",
        len(parsed.nodes), total_pruned, total_ping_ok, total_geo_ok, len(all_winners), len(top),
    )

    if console:
        console.print()
        if top:
            table = Table(title=f"Топ-{len(top)} серверов для Геоблока (AI Studio / Gemini / OpenAI / Claude)",
                          show_lines=False)
            table.add_column("#", justify="right", style="dim")
            table.add_column("Протокол", style="cyan")
            table.add_column("Страна", justify="center")
            table.add_column("Пинг", justify="right")
            table.add_column("Скорость", justify="right")
            table.add_column("Имя узла")
            for idx, item in enumerate(top, start=1):
                table.add_row(
                    str(idx),
                    item.node.protocol.upper(),
                    item.country,
                    f"{item.ping_ms:.0f} мс",
                    f"[bold green]{item.speed_mbps:.2f} Мбит/с[/bold green]",
                    item.node.name,
                )
            console.print(table)
        else:
            console.print("[yellow][!] Ни один сервер не прошёл все 3 этапа проверки.[/yellow]")

    if not top:
        return False, [], f"Ни один сервер не прошёл отбор (живых: {total_ping_ok}, геоблок/капча OK: {total_geo_ok})."

    if save_on_success:
        _save_geo_outbounds_atomic(top)
        st = load_state()
        st["geo_last_updated"] = time.time()
        st["geo_last_ok_count"] = len(top)
        st["geo_last_total_count"] = len(parsed.nodes)
        save_state(st)

    return True, top, f"Отобрано топ-{len(top)} быстрых серверов (живых: {total_ping_ok}, геоблок/капча OK: {total_geo_ok})."
