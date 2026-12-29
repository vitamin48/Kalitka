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
from typing import TYPE_CHECKING, Any, Callable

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
    temp_tag: str = ""
    port: int = 0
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
        items: list[GeoNodeResult],
        ports: list[int],
        bind_interface: str | None,
        cfg_path: Path,
) -> list[GeoNodeResult]:
    inbounds: list[dict[str, Any]] = []
    direct_ob: dict[str, Any] = {"type": "direct", "tag": "direct"}
    if bind_interface:
        direct_ob["bind_interface"] = bind_interface
    outbounds: list[dict[str, Any]] = [direct_ob]
    rules: list[dict[str, Any]] = []
    mapped: list[GeoNodeResult] = []

    for idx, (item, port) in enumerate(zip(items, ports), start=1):
        in_tag = f"in-{idx:03d}"
        out_tag = f"probe-{idx:03d}"
        ob = dict(item.node.outbound)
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
        item.temp_tag = out_tag
        item.port = port
        mapped.append(item)

    dns_direct: dict[str, Any] = {
        "type": "https",
        "tag": "dns-direct",
        "server": "8.8.8.8",
        "server_port": 443,
        "path": "/dns-query",
    }
    # Bind temporary DNS lookups to the physical interface so probes do not loop through kalitka-tun
    if bind_interface:
        dns_direct["detour"] = "direct"

    cfg = {
        "log": {"level": "error"},
        "dns": {
            "servers": [dns_direct],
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
        items: list[GeoNodeResult],
        ports: list[int],
        bind_interface: str | None,
        cfg_path: Path,
) -> tuple[list[GeoNodeResult], int]:
    """Validate temp sing-box config and drop individual broken outbounds if any."""
    active_items = list(items)
    active_ports = list(ports)
    dropped = 0
    max_attempts = min(20, len(active_items))
    use_bind = bind_interface

    for _ in range(max_attempts + 1):
        if not active_items:
            return [], dropped
        mapped = _write_temp_config(active_items, active_ports, use_bind, cfg_path)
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
        if use_bind and ("bind_interface" in err.lower() or "detour" in err.lower()):
            logger.warning("bind_interface/detour rejected by sing-box check; retrying without it: %s", err)
            use_bind = None
            continue

        # Matches both "outbound[2]" (sing-box initialize error) and "outbounds[2]" (decode error)
        m = re.search(r"outbounds?\[(\d+)\]", err)
        if m:
            ob_idx = int(m.group(1))
            node_idx = ob_idx - 1
            if 0 <= node_idx < len(active_items):
                bad = active_items.pop(node_idx)
                active_ports.pop(node_idx)
                dropped += 1
                logger.debug("Pruned invalid node '%s' (%s): %s", bad.node.name, bad.node.protocol, err[:200])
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


def _check_response_google_block(resp: httpx.Response) -> str:
    urls = [str(r.url).lower() for r in (resp.history or [])] + [str(resp.url).lower()]
    url_low = " ".join(urls)
    body_low = (resp.text or "")[:20000].lower()

    if "/sorry/" in url_low or "captcha-form" in body_low:
        return "капча /sorry/"
    if "unusual traffic" in body_low or "подозрительный трафик" in body_low:
        return "капча (подозрительный трафик)"
    if (
            "available-regions" in url_low
            or "available_regions" in url_low
            or "unsupported" in url_low
            or "available regions for google ai studio" in body_low
            or "your region may not be supported" in body_low
            or "not available in your country" in body_low
            or "region is not supported" in body_low
    ):
        return "регион не поддерживается (available-regions)"
    return ""


def _probe_country_only(item: GeoNodeResult, blacklist: set[str]) -> GeoNodeResult:
    """Fast country check for full-VPN mode (skips AI Studio & Gemini captcha probes)."""
    proxy_url = f"socks5://127.0.0.1:{item.port}"
    try:
        with httpx.Client(
                proxy=proxy_url,
                timeout=httpx.Timeout(GEO_CHECK_TIMEOUT_SEC),
                trust_env=False,
                follow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        ) as client:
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
            item.geo_ok = True
            item.geo_reason = "OK"
            return item
    except Exception as exc:
        item.geo_reason = f"ошибка ({type(exc).__name__})"
        return item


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

            # 3) Reachability + available-regions check on aistudio.google.com
            st_resp = client.get("https://aistudio.google.com/")
            st_reason = _check_response_google_block(st_resp)
            if st_reason:
                item.geo_reason = f"AI Studio {st_reason} ({loc})"
                return item

            # 4) Strict /sorry/ captcha & geoblock check on gemini.google.com (filters dirty shared IPs)
            gm_resp = client.get("https://gemini.google.com/")
            gm_reason = _check_response_google_block(gm_resp)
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


def _run_stage_over_chunks(
        stage_tag: str,
        items: list[GeoNodeResult],
        bind_if: str | None,
        tmp_dir: Path,
        max_workers: int,
        worker_fn: Callable[[GeoNodeResult], GeoNodeResult],
        on_result: Callable[[int, int, GeoNodeResult], None],
        console: Console | None,
) -> tuple[list[GeoNodeResult], int]:
    """Run a single filter stage across ALL items in CHUNK_SIZE batches with unified global progress."""
    total = len(items)
    done_cnt = 0
    total_pruned = 0
    processed: list[GeoNodeResult] = []
    lock = threading.Lock()
    chunks = [items[i:i + CHUNK_SIZE] for i in range(0, total, CHUNK_SIZE)]

    for c_idx, chunk in enumerate(chunks, start=1):
        if console and len(chunks) > 1:
            console.print(f"  [dim]• Группа {c_idx}/{len(chunks)} ({len(chunk)} из {total} узлов)...[/dim]")

        ports = _find_free_ports(len(chunk), start_port=20100)
        if len(ports) < len(chunk):
            logger.warning("Could only allocate %d free local ports for chunk of %d", len(ports), len(chunk))
            chunk = chunk[:len(ports)]

        cfg_path = tmp_dir / f"{stage_tag}_{c_idx}.json"
        mapped, pruned = _check_and_prune_temp_nodes(chunk, ports, bind_if, cfg_path)
        total_pruned += pruned
        if pruned and console:
            console.print(f"    [dim]Отброшено несовместимых с sing-box узлов: {pruned}[/dim]")
        if not mapped:
            with lock:
                done_cnt += len(chunk)
            continue

        proc = subprocess.Popen(
            [str(SINGBOX_EXE), "run", "-c", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            if not _wait_port(mapped[0].port, timeout_sec=5.0):
                if proc.poll() is not None:
                    logger.warning("Temp sing-box (%s) exited immediately (rc=%s)", stage_tag, proc.returncode)
                    if console:
                        console.print(f"    [red][!] Временный sing-box завершился с кодом {proc.returncode}[/red]")
                    with lock:
                        done_cnt += len(mapped)
                    continue
            time.sleep(0.3)

            with ThreadPoolExecutor(max_workers=min(max_workers, len(mapped))) as pool:
                futures = [pool.submit(worker_fn, it) for it in mapped]
                for fut in as_completed(futures):
                    res = fut.result()
                    with lock:
                        done_cnt += 1
                        cur_idx = done_cnt
                        processed.append(res)
                    on_result(cur_idx, total, res)
        finally:
            _stop_temp_proc(proc)

    return processed, total_pruned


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
        check_geoblock: bool = True,
) -> tuple[bool, list[GeoNodeResult], str]:
    """
    Download & parse subscription/keys, then run 3 GLOBAL parallel stages across all nodes:
      1) Ping ALL nodes (generate_204, timeout 5s)
      2) Country check (and if check_geoblock=True: AI Studio available-regions + Gemini /sorry/ captcha)
      3) Download speed ALL survivors (~1 MB)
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

    all_items = [GeoNodeResult(node=n) for n in parsed.nodes]
    total_pruned = 0
    ping_survivors: list[GeoNodeResult] = []
    geo_survivors: list[GeoNodeResult] = []
    speed_winners: list[GeoNodeResult] = []

    try:
        # Global Stage 1: Ping ALL nodes
        if console:
            console.print(
                f"\n[cyan]Этап 1/3: Пинг всех {len(all_items)} узлов "
                f"(таймаут {int(PING_TIMEOUT_SEC)} с, до {MAX_WORKERS} потоков)...[/cyan]"
            )

        def _on_ping(idx: int, total: int, res: GeoNodeResult) -> None:
            if console and (idx == total or idx % 5 == 0 or res.ping_ok):
                console.print(
                    f"  [dim][{idx}/{total}][/dim] "
                    + (
                        f"[green]OK[/green] {res.ping_ms:.0f} мс — {res.node.protocol} | {res.node.name}"
                        if res.ping_ok
                        else f"[dim]нет ответа[/dim] — {res.node.name}"
                    )
                )

        ping_results, pruned1 = _run_stage_over_chunks(
            stage_tag="ping",
            items=all_items,
            bind_if=bind_if,
            tmp_dir=tmp_dir,
            max_workers=MAX_WORKERS,
            worker_fn=_probe_ping,
            on_result=_on_ping,
            console=console,
        )
        total_pruned += pruned1
        ping_survivors = [r for r in ping_results if r.ping_ok]
        if console:
            console.print(
                f"[bold]Итого Этап 1 (Пинг):[/bold] живых [green]{len(ping_survivors)}[/green] из {len(all_items)}."
            )

        # Global Stage 2: Country check (+ optional AI Studio / Gemini captcha check)
        if ping_survivors:
            if console:
                if check_geoblock:
                    console.print(
                        f"\n[cyan]Этап 2/3: Проверка страны, AI Studio и капчи Gemini ({len(ping_survivors)} узлов, "
                        f"исключаем {', '.join(sorted(blacklist))})...[/cyan]"
                    )
                else:
                    console.print(
                        f"\n[cyan]Этап 2/3: Быстрая проверка страны ({len(ping_survivors)} узлов, "
                        f"исключаем {', '.join(sorted(blacklist))}; проверка AI/капчи пропущена)...[/cyan]"
                    )

            def _on_geo(idx: int, total: int, res: GeoNodeResult) -> None:
                if console:
                    c_label = res.country or "??"
                    console.print(
                        f"  [dim][{idx}/{total}][/dim] "
                        + (
                            f"[green]OK[/green] [{c_label}] {res.ping_ms:.0f} мс — {res.node.name}"
                            if res.geo_ok
                            else f"[yellow]отсев[/yellow] [{c_label}] {res.geo_reason} — {res.node.name}"
                        )
                    )

            stage2_fn = (
                (lambda it: _probe_geoblock(it, blacklist))
                if check_geoblock
                else (lambda it: _probe_country_only(it, blacklist))
            )
            geo_results, pruned2 = _run_stage_over_chunks(
                stage_tag="geo",
                items=ping_survivors,
                bind_if=bind_if,
                tmp_dir=tmp_dir,
                max_workers=MAX_WORKERS,
                worker_fn=stage2_fn,
                on_result=_on_geo,
                console=console,
            )
            total_pruned += pruned2
            geo_survivors = [r for r in geo_results if r.geo_ok]
            stage2_title = "Геоблок/капча" if check_geoblock else "Страна"
            if console:
                console.print(
                    f"[bold]Итого Этап 2 ({stage2_title}):[/bold] прошли [green]{len(geo_survivors)}[/green] из {len(ping_survivors)}."
                )

        # Global Stage 3: Speed test (~1 MB) on ALL survivors
        if geo_survivors:
            if console:
                console.print(
                    f"\n[cyan]Этап 3/3: Замер скорости загрузки (~1 МБ, {len(geo_survivors)} узлов)...[/cyan]"
                )

            def _on_speed(idx: int, total: int, res: GeoNodeResult) -> None:
                if console:
                    console.print(
                        f"  [dim][{idx}/{total}][/dim] "
                        + (
                            f"[green]OK[/green] [{res.country}] [bold green]{res.speed_mbps:.2f} Мбит/с[/bold green] ({res.ping_ms:.0f} мс) — {res.node.name}"
                            if res.speed_ok
                            else f"[dim]медленно/обрыв[/dim] [{res.country}] {res.speed_mbps:.2f} Мбит/с — {res.node.name}"
                        )
                    )

            speed_results, pruned3 = _run_stage_over_chunks(
                stage_tag="speed",
                items=geo_survivors,
                bind_if=bind_if,
                tmp_dir=tmp_dir,
                max_workers=8,
                worker_fn=_probe_speed,
                on_result=_on_speed,
                console=console,
            )
            total_pruned += pruned3
            speed_winners = [r for r in speed_results if r.speed_ok]
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            if base_tmp.exists() and not any(base_tmp.iterdir()):
                base_tmp.rmdir()
        except Exception:
            pass

    speed_winners.sort(key=lambda r: (r.speed_mbps, -r.ping_ms), reverse=True)
    top = speed_winners[:TOP_GEO_NODES]

    logger.info(
        "Geo filter done (check_ai=%s): parsed=%d pruned=%d ping_ok=%d geo_ok=%d speed_ok=%d saved_top=%d",
        check_geoblock, len(parsed.nodes), total_pruned, len(ping_survivors), len(geo_survivors), len(speed_winners),
        len(top),
    )

    if console:
        console.print()
        if top:
            table_title = (
                f"Топ-{len(top)} серверов (AI / Геоблок проверены)"
                if check_geoblock
                else f"Топ-{len(top)} быстрых серверов подписки"
            )
            table = Table(title=table_title, show_lines=False)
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
        stage2_lbl = "геоблок/капча OK" if check_geoblock else "страна OK"
        return False, [], f"Ни один сервер не прошёл отбор (живых: {len(ping_survivors)}, {stage2_lbl}: {len(geo_survivors)})."

    if save_on_success:
        _save_geo_outbounds_atomic(top)
        st = load_state()
        st["geo_last_updated"] = time.time()
        st["geo_last_ok_count"] = len(top)
        st["geo_last_total_count"] = len(parsed.nodes)
        st["geo_last_checked_ai"] = bool(check_geoblock)
        save_state(st)

    stage2_lbl = "геоблок/капча OK" if check_geoblock else "страна OK"
    return True, top, f"Отобрано топ-{len(top)} быстрых серверов (живых: {len(ping_survivors)}, {stage2_lbl}: {len(geo_survivors)})."
