from __future__ import annotations

import logging
import os
import queue
import re
import shlex
import subprocess
import threading
import time
from pathlib import Path

from rich.console import Console

from bench.tester import DeepTestResult, YouTubeDeepTester
from config.settings import BLOCKCHECK_LOG_FILE
from core.engine import Winws2Engine
from core.updater import BundlePaths

logger = logging.getLogger(__name__)

BLOCKCHECK_IDLE_TIMEOUT_SEC = 90.0
BLOCKCHECK_TOTAL_TIMEOUT_SEC = 600.0


def _to_cygwin_mixed_path(path: Path) -> str:
    return path.resolve().as_posix()


def parse_blockcheck2_strategies(output_lines: list[str]) -> list[list[str]]:
    """Extract unique winws2 / nfqws2 desync strategy argument lists from blockcheck2 output."""
    candidates: list[list[str]] = []
    seen: set[str] = set()

    for line in output_lines:
        clean = line.strip()
        if "--lua-desync=" not in clean:
            continue

        # blockcheck2 outputs summary lines with winws2/nfqws2 flags or pure --lua-desync chains
        idx = clean.find("--lua-desync=")
        m = re.search(r"((?:--(?:payload|out-range|in-range|in-seq|out-seq|ip-id|lua-desync|blob)=\S+\s*)+)", clean)
        fragment = m.group(1).strip() if m else clean[idx:].strip()

        # Strip blockcheck domain/curl labels if trailing text exists
        tokens: list[str] = []
        try:
            parts = shlex.split(fragment)
        except ValueError:
            parts = fragment.split()

        for tok in parts:
            if tok.startswith("--"):
                if tok.startswith(
                        ("--wf-", "--lua-init=", "--filter-tcp=", "--filter-udp=", "--filter-l7=", "--hostlist")):
                    continue
                tokens.append(tok)

        if any(t.startswith("--lua-desync=") for t in tokens):
            sig = " ".join(tokens)
            if sig not in seen:
                seen.add(sig)
                candidates.append(tokens)

    logger.info("Parsed %d candidate strategies from blockcheck2 output", len(candidates))
    return candidates


def _stop_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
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


def run_blockcheck2_for_youtube(
        bundle: BundlePaths,
        domains_file: Path,
        console: Console,
        target_domain: str = "www.youtube.com",
) -> tuple[list[str] | None, DeepTestResult | None]:
    """Approach 2: Run official bol-van blockcheck2.sh via Cygwin against YouTube and verify winner."""
    if not bundle.cygwin_bash or not bundle.blockcheck2_sh:
        console.print("[red]В скачанном zapret-win-bundle не найден Cygwin bash.exe или blockcheck2.sh.[/red]")
        logger.error("Missing cygwin_bash=%s or blockcheck2_sh=%s", bundle.cygwin_bash, bundle.blockcheck2_sh)
        return None, None

    bc2_posix = _to_cygwin_mixed_path(bundle.blockcheck2_sh)
    bash_cmd = (
        f'BATCH=1 DOMAINS="{target_domain}" CURL_CMD=1 SKIP_DNSCHECK=1 '
        f'ENABLE_HTTP=0 ENABLE_HTTPS_TLS12=1 ENABLE_HTTPS_TLS13=1 ENABLE_HTTP3=0 '
        f'"{bc2_posix}"'
    )

    console.print(f"[cyan]Запуск официального blockcheck2.sh для {target_domain} (может занять 2–6 минут)...[/cyan]")
    console.print(f"[dim]Полный лог сохраняется в: {BLOCKCHECK_LOG_FILE}[/dim]\n")
    logger.info("Starting Cygwin blockcheck2: %s -l -c %s", bundle.cygwin_bash, bash_cmd)

    env = os.environ.copy()
    env["CHERE_INVOKING"] = "1"

    output_lines: list[str] = []
    proc = subprocess.Popen(
        [str(bundle.cygwin_bash), "-l", "-c", bash_cmd],
        cwd=str(bundle.cygwin_bash.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )

    line_queue: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        assert proc.stdout is not None
        try:
            for raw_line in proc.stdout:
                line_queue.put(raw_line)
        finally:
            line_queue.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    start_ts = time.monotonic()
    try:
        with BLOCKCHECK_LOG_FILE.open("w", encoding="utf-8") as log_f:
            while True:
                elapsed = time.monotonic() - start_ts
                if elapsed >= BLOCKCHECK_TOTAL_TIMEOUT_SEC:
                    console.print(
                        f"\n[yellow]blockcheck2 превысил общий таймаут ({int(BLOCKCHECK_TOTAL_TIMEOUT_SEC)} с) — останавливаю.[/yellow]"
                    )
                    logger.warning("blockcheck2 exceeded total timeout of %.0fs", BLOCKCHECK_TOTAL_TIMEOUT_SEC)
                    _stop_proc(proc)
                    break

                wait_timeout = min(BLOCKCHECK_IDLE_TIMEOUT_SEC, BLOCKCHECK_TOTAL_TIMEOUT_SEC - elapsed)
                try:
                    raw = line_queue.get(timeout=max(0.5, wait_timeout))
                except queue.Empty:
                    console.print(
                        f"\n[yellow]blockcheck2 не выводил данные {int(BLOCKCHECK_IDLE_TIMEOUT_SEC)} с (зависание) — останавливаю.[/yellow]"
                    )
                    logger.warning("blockcheck2 exceeded idle timeout of %.0fs", BLOCKCHECK_IDLE_TIMEOUT_SEC)
                    _stop_proc(proc)
                    break

                if raw is None:
                    break

                line = raw.rstrip("\r\n")
                output_lines.append(line)
                log_f.write(line + "\n")
                logger.debug("[blockcheck2] %s", line)
                if "AVAILABLE" in line or "working" in line.lower() or "COMMON" in line or "--lua-desync" in line:
                    console.print(f"  [green]{line}[/green]")
                elif "FAIL" in line or "ERROR" in line or "not working" in line.lower():
                    console.print(f"  [dim]{line}[/dim]")
                else:
                    console.print(f"  {line}", style="white")
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        _stop_proc(proc)
    except KeyboardInterrupt:
        console.print("\n[yellow]blockcheck2 прерван пользователем.[/yellow]")
        _stop_proc(proc)
    finally:
        reader_thread.join(timeout=1.5)

    candidates = parse_blockcheck2_strategies(output_lines)
    if not candidates:
        console.print("[yellow]blockcheck2 не нашёл готовых стратегий для YouTube.[/yellow]")
        return None, None

    console.print(
        f"\n[cyan]blockcheck2 нашёл кандидатов: {len(candidates)}. Проверяю топ-5 на реальном видео googlevideo...[/cyan]")
    tester = YouTubeDeepTester()
    engine = Winws2Engine(bundle)

    best_tcp_args: list[str] | None = None
    best_res: DeepTestResult | None = None

    for idx, tcp_args in enumerate(candidates[:5], start=1):
        console.print(f"  ({idx}/5) Проверка: [cyan]{' '.join(tcp_args)}[/cyan]")
        try:
            engine.start(
                domains_file=domains_file,
                tcp_args=tcp_args,
                udp_args=["--payload=quic_initial", "--lua-desync=fake:blob=fake_default_quic:repeats=6"],
            )
            time.sleep(1.2)
            res = tester.run_deep_test() if engine.is_running() else DeepTestResult(error="winws2 exited")
        finally:
            engine.stop()
            time.sleep(0.4)

        if res.success:
            console.print(f"    [green][OK][/green] {res.googlevideo_speed_mbps:.2f} Мбит/с")
            if best_res is None or res.score > best_res.score:
                best_res = res
                best_tcp_args = tcp_args
        else:
            console.print(f"    [red][FAIL][/red] {res.error}")

    if best_tcp_args is None:
        # Fallback to first candidate if none passed googlevideo
        return candidates[0], best_res
    return best_tcp_args, best_res
