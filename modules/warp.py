from __future__ import annotations

import logging
import os
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rich.prompt import Prompt
from rich.table import Table

from config.settings import (
    APP_DIR,
    RUNTIME_DOMAINS_YOUTUBE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.engine import Winws2Engine
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.ui_widgets import select_menu
from core.updater import BundlePaths

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)

CANDIDATE_SNIS = [
    "avito.ru",
    "rutube.ru",
    "ozon.ru",
    "wildberries.ru",
    "cloudflare-dns.com",
    "mail.ru",
    "dzen.ru",
    "vk.com",
]

REG_STRATEGIES = [
    (
        "fakedsplit (tcp_md5 + autottl)",
        ["--out-range=-d10", "--payload=tls_client_hello",
         "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:tcp_md5"],
    ),
    (
        "hostfakesplit (www.google.com)",
        ["--payload=tls_client_hello", "--lua-desync=hostfakesplit:midhost=midsld:host=www.google.com:tcp_md5"],
    ),
    (
        "multidisorder (pos=1,midsld)",
        ["--payload=tls_client_hello", "--lua-desync=multidisorder:pos=1,midsld"],
    ),
]


@dataclass
class WarpProfileResult:
    sni: str
    http2: bool
    port: int
    warp_on: bool = False
    colo: str = "-"
    loc: str = "-"
    speed_mbps: float = 0.0


def _curl_bin() -> str:
    if IS_WINDOWS:
        return "curl.exe"
    return shutil.which("curl") or "curl"


def _is_port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))
            return True
    except OSError:
        return False


def get_free_warp_port(start_port: int = 1080) -> int:
    for p in range(start_port, 65000):
        if _is_port_free(p):
            return p
    return 1080


def _wait_port_open(port: int, timeout_sec: float = 5.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def build_usque_args(state: dict, socks_port: int | None = None) -> list[str]:
    port = int(socks_port or state.get("warp_socks_port") or 1080)
    sni = str(state.get("warp_sni") or "avito.ru")
    remote_port = int(state.get("warp_port") or 443)
    use_h2 = bool(state.get("warp_http2"))

    args = [
        "-c", str(WARP_CONFIG_FILE),
        "socks",
        "-b", "127.0.0.1",
        "-p", str(port),
        "-P", str(remote_port),
        "-s", sni,
    ]
    if use_h2:
        args.append("--http2")
    args.append("--always-reconnect")
    return args


def _run_usque_register(timeout_sec: int = 12) -> bool:
    try:
        res = subprocess.run(
            [str(USQUE_EXE), "-c", str(WARP_CONFIG_FILE), "register", "-a"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        logger.info("usque register rc=%s out=%s", res.returncode, (res.stdout + res.stderr).strip()[:400])
        return res.returncode == 0 and WARP_CONFIG_FILE.exists()
    except subprocess.TimeoutExpired:
        logger.warning("usque register timed out after %ds", timeout_sec)
        return False
    except OSError as exc:
        logger.warning("usque register OS error: %s", exc)
        return False


def _lazy_fetch_bundle_for_warp_reg(console: Console) -> BundlePaths | None:
    """Download zapret2 (with Defender exclusion on Windows) only when direct WARP registration fails."""
    from core.security_check import add_defender_exclusion, get_security_status
    from core.updater import check_and_update_bundle, discover_bundle_paths

    existing = discover_bundle_paths()
    if existing is not None:
        return existing

    sec = get_security_status()
    if IS_WINDOWS and sec.defender_realtime and sec.app_dir_excluded is False:
        ok, msg = add_defender_exclusion(APP_DIR)
        if ok:
            logger.info("Auto-added Windows Defender exclusion for %s", APP_DIR)
            console.print(
                f"  [green][OK][/green] Папка [bold]{APP_DIR}[/bold] автоматически добавлена в исключения Защитника Windows (удаляется при полном удалении).")
        else:
            logger.warning("Auto-add Defender exclusion failed: %s", msg)
            console.print(f"  [yellow][!][/yellow] Не удалось автоматически добавить исключение Защитника: {msg}")

    upd_ok, upd_msg, bundle = check_and_update_bundle(force=False, console=console)
    console.print(f"  [{'green' if upd_ok else 'red'}]{upd_msg}[/{'green' if upd_ok else 'red'}]")
    return bundle


def ensure_warp_registered(bundle: BundlePaths | None, console: Console) -> bool:
    """Register WARP config.json: direct -> lazy zapret2 DPI bypass -> manual VPN prompt fallback."""
    if WARP_CONFIG_FILE.exists():
        console.print("[green][OK][/green] Найден сохранённый конфиг Cloudflare WARP.")
        return True

    if not USQUE_EXE.exists():
        console.print("[red]usque не найден.[/red]")
        return False

    console.print("[cyan][*] Шаг 1: Прямая регистрация Cloudflare WARP (таймаут 12 сек)...[/cyan]")
    if _run_usque_register(timeout_sec=12):
        console.print("[green][OK] Регистрация WARP выполнена напрямую![/green]")
        return True

    engine_name = "nfqws2" if IS_LINUX else "winws2.exe"
    console.print(
        f"[yellow][!] Прямой доступ к api.cloudflareclient.com заблокирован. Пробую бесплатный обход через {engine_name}...[/yellow]")
    if bundle is None:
        bundle = _lazy_fetch_bundle_for_warp_reg(console)

    if bundle is not None:
        engine = Winws2Engine(bundle)
        for name, tcp_args in REG_STRATEGIES:
            console.print(f"  [*] {engine_name} [{name}] ...")
            raw_args = [
                "--filter-tcp=443",
                "--filter-l7=tls",
                "--hostlist-domains=api.cloudflareclient.com",
                *tcp_args,
            ]
            try:
                engine.start(domains_file=RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
                time.sleep(1.2)
                if engine.is_running() and _run_usque_register(timeout_sec=15):
                    console.print(
                        f"[green][OK] Бесплатная регистрация WARP через {engine_name} [{name}] прошла успешно![/green]")
                    return True
                console.print("    [dim][FAIL] стратегия не пробила api.cloudflareclient.com[/dim]")
            except Exception as exc:
                logger.warning("%s WARP reg strategy %s failed: %s", engine_name, name, exc)
            finally:
                engine.stop()
                time.sleep(0.4)

    while True:
        console.print("\n[yellow][!] Не удалось зарегистрировать WARP автоматически.[/yellow]")
        ans = Prompt.ask("Включите свой VPN на 10 секунд и нажмите Enter (или 'q' для отмены)", default="")
        if ans.strip().lower() == "q":
            return False
        if _run_usque_register(timeout_sec=15):
            console.print("[green][OK] Регистрация WARP выполнена! Теперь VPN можно снова выключить.[/green]")
            return True


def check_warp_via_socks(socks_port: int, measure_speed: bool = False) -> tuple[bool, str, str, float]:
    proxy_url = f"socks5h://127.0.0.1:{socks_port}"
    curl = _curl_bin()
    try:
        res = subprocess.run(
            [curl, "-sS", "--max-time", "7", "-x", proxy_url, "https://cloudflare.com/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode != 0 or "warp=on" not in res.stdout:
            return False, "-", "-", 0.0

        colo, loc = "-", "-"
        for line in res.stdout.splitlines():
            if line.startswith("colo="):
                colo = line.split("=", 1)[1].strip()
            elif line.startswith("loc="):
                loc = line.split("=", 1)[1].strip()

        speed_mbps = 0.0
        if measure_speed:
            sp = subprocess.run(
                [
                    curl, "-s", "-o", os.devnull, "-w", "%{speed_download}",
                    "--max-time", "16", "-x", proxy_url,
                    "https://speed.cloudflare.com/__down?bytes=8000000",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            try:
                speed_bytes = float((sp.stdout or "").strip())
                speed_mbps = round((speed_bytes * 8.0) / 1_000_000.0, 2)
            except ValueError:
                speed_mbps = 0.0

        return True, colo, loc, speed_mbps
    except Exception as exc:
        logger.debug("check_warp_via_socks failed: %s", exc)
        return False, "-", "-", 0.0


def _test_single_warp_sni(sni: str, http2: bool, remote_port: int, local_port: int) -> WarpProfileResult:
    result = WarpProfileResult(sni=sni, http2=http2, port=remote_port)
    cmd = [
        str(USQUE_EXE),
        "-c", str(WARP_CONFIG_FILE),
        "socks",
        "-b", "127.0.0.1",
        "-p", str(local_port),
        "-P", str(remote_port),
        "-s", sni,
    ]
    if http2:
        cmd.append("--http2")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0
    with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
        proc = subprocess.Popen(
            cmd,
            stdout=lf,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
            start_new_session=IS_LINUX,
        )
        try:
            if not _wait_port_open(local_port, 5.0):
                return result
            for _ in range(2):
                ok, colo, loc, mbps = check_warp_via_socks(local_port, measure_speed=True)
                if ok:
                    result.warp_on = True
                    result.colo = colo
                    result.loc = loc
                    result.speed_mbps = mbps
                    return result
                time.sleep(0.5)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            time.sleep(0.25)
    return result


def pick_best_warp_profile(console: Console) -> WarpProfileResult | None:
    """Benchmark HTTP/3 SNIs (with HTTP/2 fallback), save top-3 working SNIs and apply winner."""
    if not WARP_CONFIG_FILE.exists():
        return None

    state = load_state()
    local_port = get_free_warp_port(int(state.get("warp_socks_port") or 1080))
    results: list[WarpProfileResult] = []

    console.print(f"\n[cyan]Подбор лучшего SNI для Cloudflare WARP (HTTP/3, {len(CANDIDATE_SNIS)} доменов)...[/cyan]")
    for idx, sni in enumerate(CANDIDATE_SNIS, start=1):
        console.print(f"  ({idx}/{len(CANDIDATE_SNIS)}) H3 -s [cyan]{sni}[/cyan] ...")
        r = _test_single_warp_sni(sni=sni, http2=False, remote_port=443, local_port=local_port)
        results.append(r)
        if r.warp_on:
            console.print(
                f"    [green][OK][/green] colo={r.colo} loc={r.loc} | [bold green]{r.speed_mbps:.2f} Мбит/с[/bold green]")
        else:
            console.print("    [dim][FAIL] таймаут[/dim]")

    working = [r for r in results if r.warp_on]
    if not working:
        console.print("[yellow]HTTP/3 не пробился — пробую резервный транспорт HTTP/2 (TCP)...[/yellow]")
        for sni in ("avito.ru", "ozon.ru", "rutube.ru", "cloudflare-dns.com"):
            console.print(f"  [*] H2 -s [cyan]{sni}[/cyan] ...")
            r = _test_single_warp_sni(sni=sni, http2=True, remote_port=443, local_port=local_port)
            results.append(r)
            if r.warp_on:
                console.print(f"    [green][OK][/green] colo={r.colo} | {r.speed_mbps:.2f} Мбит/с")
                working.append(r)

    table = Table(title="Результаты теста SNI для Cloudflare WARP (usque)")
    table.add_column("Режим")
    table.add_column("SNI (-s)", style="cyan")
    table.add_column("warp=on", justify="center")
    table.add_column("Узел", justify="center")
    table.add_column("Скорость", justify="right")

    ranked = sorted(results, key=lambda x: (1 if x.warp_on else 0, x.speed_mbps), reverse=True)
    for r in ranked:
        table.add_row(
            "H2" if r.http2 else "H3",
            r.sni,
            "[green]ДА[/green]" if r.warp_on else "[red]НЕТ[/red]",
            r.colo,
            f"{r.speed_mbps:.2f} Мбит/с" if r.warp_on else "-",
        )
    console.print()
    console.print(table)

    if not working:
        return None

    sorted_working = sorted(working, key=lambda x: x.speed_mbps, reverse=True)
    top3: list[dict] = []
    seen_keys: set[tuple[str, bool, int]] = set()
    for item in sorted_working:
        key = (item.sni, item.http2, item.port)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        top3.append({
            "sni": item.sni,
            "http2": item.http2,
            "port": item.port,
            "speed_mbps": item.speed_mbps,
        })
        if len(top3) >= 3:
            break

    winner = sorted_working[0]
    state["warp_socks_port"] = local_port
    state["warp_sni"] = winner.sni
    state["warp_http2"] = winner.http2
    state["warp_port"] = winner.port
    state["warp_speed_mbps"] = winner.speed_mbps
    state["warp_top_snis"] = top3
    save_state(state)
    logger.info("WARP winner: sni=%s h2=%s speed=%.2f Mbps top3=%s", winner.sni, winner.http2, winner.speed_mbps, top3)
    return winner


def switch_warp_sni_from_top(console: Console) -> tuple[bool, str]:
    """Allow quick switching between saved top-3 WARP SNIs without re-benchmarking."""
    state = load_state()
    top3 = list(state.get("warp_top_snis") or [])
    if not top3:
        return False, "Сохранённый список топ-3 SNI пуст. Запустите подбор SNI."

    cur_sni = str(state.get("warp_sni") or "")
    cur_h2 = bool(state.get("warp_http2"))

    options: list[tuple[str, str]] = []
    for idx, entry in enumerate(top3):
        sni = str(entry.get("sni", ""))
        h2 = bool(entry.get("http2", False))
        spd = float(entry.get("speed_mbps", 0.0))
        proto = "H2" if h2 else "H3"
        active_mark = "  ← текущий" if (sni == cur_sni and h2 == cur_h2) else ""
        options.append((str(idx), f"{proto} | -s {sni} ({spd:.2f} Мбит/с){active_mark}"))
    options.append(("back", "Назад"))

    picked = select_menu(
        title="БЫСТРОЕ ПЕРЕКЛЮЧЕНИЕ SNI WARP (ТОП-3)",
        options=options,
        default_index=0,
        console=console,
        allow_esc=True,
        esc_value="back",
    )
    if picked == "back":
        return False, "Отменено."

    chosen = top3[int(picked)]
    state["warp_sni"] = str(chosen["sni"])
    state["warp_http2"] = bool(chosen.get("http2", False))
    state["warp_port"] = int(chosen.get("port", 443))
    state["warp_speed_mbps"] = float(chosen.get("speed_mbps", 0.0))
    save_state(state)
    proto = "H2" if state["warp_http2"] else "H3"
    return True, f"Выбран SNI: {proto} -s {state['warp_sni']}."
