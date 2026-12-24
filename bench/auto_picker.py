from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

from bench.tester import DeepTestResult, YouTubeDeepTester, check_system_dns
from core.engine import Winws2Engine
from core.updater import BundlePaths

logger = logging.getLogger(__name__)

_FAKE_DESYNC_RE = re.compile(r"--lua-desync=(?:fake|fakedsplit|hostfakesplit|syndata)\b")


@dataclass
class StrategyBenchmark:
    strategy: dict
    result: DeepTestResult


def load_strategies(strategies_file: Path) -> list[dict]:
    raw = json.loads(strategies_file.read_text(encoding="utf-8"))
    items = raw.get("strategies", [])
    logger.info("Loaded %d strategies from %s", len(items), strategies_file)
    return items


def _strategy_has_fake(strategy: dict) -> bool:
    for tok in strategy.get("tcp_args") or []:
        if _FAKE_DESYNC_RE.search(str(tok)):
            return True
    return False


def _rank_strategies(results: list[StrategyBenchmark]) -> list[StrategyBenchmark]:
    working = [x for x in results if x.result.success]
    non_working = sorted([x for x in results if not x.result.success], key=lambda x: x.result.score, reverse=True)
    if not working:
        return non_working

    top_speed = max(x.result.googlevideo_speed_mbps for x in working)
    # Within 10% of peak speed, prefer fake-free strategies to reduce TLSV1_ALERT_PROTOCOL_VERSION risk
    threshold = top_speed * 0.90
    near_top = [x for x in working if x.result.googlevideo_speed_mbps >= threshold]
    others = [x for x in working if x.result.googlevideo_speed_mbps < threshold]

    near_top.sort(key=lambda x: (0 if _strategy_has_fake(x.strategy) else 1, x.result.score), reverse=True)
    others.sort(key=lambda x: x.result.score, reverse=True)
    return near_top + others + non_working


def _is_network_or_dns_drop(err: str) -> bool:
    low = (err or "").lower()
    return any(tok in low for tok in ("getaddrinfo failed", "11001", "10051", "отключенной сети"))


def pick_top_strategies(
        bundle: BundlePaths,
        domains_file: Path,
        strategies_file: Path,
        console: Console,
        top_n: int = 3,
) -> list[StrategyBenchmark]:
    """Benchmark catalog strategies using deep YouTube + googlevideo test and return ranked top-N."""
    dns_ok, ips, dns_err = check_system_dns("www.youtube.com")
    if not dns_ok:
        console.print("\n[bold red]ОШИБКА СИСТЕМНОГО DNS: www.youtube.com не разрешается в IP![/bold red]")
        console.print(f"[yellow]Детали: {dns_err}[/yellow]")
        console.print(
            "[dim]Если вы только что закрыли Happ/VPN — подождите 5 секунд или перезапустите сетевой адаптер / включите DoH в Windows.[/dim]")
        return []

    console.print(f"[dim]DNS OK: www.youtube.com -> {', '.join(ips[:3])}[/dim]")

    strategies = load_strategies(strategies_file)
    if not strategies:
        console.print("[red]Каталог стратегий пуст![/red]")
        return []

    tester = YouTubeDeepTester()
    engine = Winws2Engine(bundle)
    results: list[StrategyBenchmark] = []

    console.print(f"\n[cyan]Запуск глубокого перебора {len(strategies)} стратегий...[/cyan]")

    for idx, strat in enumerate(strategies, start=1):
        name = strat.get("name", strat.get("id", f"strategy_{idx}"))
        console.print(f"[bold white]({idx}/{len(strategies)})[/bold white] Тестирую: [cyan]{name}[/cyan] ...")
        logger.info("=== Benchmarking strategy [%d/%d] %s ===", idx, len(strategies), strat.get("id"))

        try:
            engine.start(
                domains_file=domains_file,
                tcp_args=strat.get("tcp_args", []),
                udp_args=strat.get("udp_args", []),
                enable_debug_log=False,
            )
            time.sleep(1.2)
            if not engine.is_running():
                res = DeepTestResult(error="winws2.exe завершился сразу после запуска (проверьте лог)")
            else:
                res = tester.run_deep_test()
        except Exception as exc:
            logger.exception("Benchmark exception for %s: %s", name, exc)
            res = DeepTestResult(error=str(exc))
        finally:
            engine.stop()
            time.sleep(0.4)

        results.append(StrategyBenchmark(strategy=strat, result=res))

        if res.success:
            mode_tag = " [без фейков]" if not _strategy_has_fake(strat) else ""
            console.print(
                f"  [green][OK][/green] youtube.com ({res.youtube_ms:.0f} мс) | "
                f"googlevideo: [bold green]{res.googlevideo_speed_mbps:.2f} Мбит/с[/bold green]{mode_tag} "
                f"({res.downloaded_bytes // 1024} КБ за {res.elapsed_sec:.2f} с)"
            )
        elif res.youtube_ok:
            console.print(
                f"  [yellow][ЧАСТИЧНО][/yellow] youtube.com открылся, но поток не прошёл: {res.error}"
            )
        else:
            console.print(f"  [red][FAIL][/red] {res.error}")
            if _is_network_or_dns_drop(res.error):
                recheck_ok, _, recheck_err = check_system_dns("www.youtube.com")
                if not recheck_ok:
                    console.print(
                        "\n[bold red][!] Сеть или системный DNS отвалились во время перебора — останавливаю тест.[/bold red]"
                    )
                    console.print(f"[yellow]Детали: {recheck_err}[/yellow]")
                    logger.warning("Aborting strategy benchmark due to mid-run network/DNS failure: %s", recheck_err)
                    break

    table = Table(title="Результаты глубокого теста стратегий YouTube", show_lines=True)
    table.add_column("Стратегия", style="cyan")
    table.add_column("youtube.com", justify="center")
    table.add_column("googlevideo", justify="right")
    table.add_column("Оценка", justify="right")
    table.add_column("Детали", style="dim")

    ranked = _rank_strategies(results)
    for item in ranked:
        r = item.result
        yt_col = f"[green]{r.youtube_ms:.0f} мс[/green]" if r.youtube_ok else "[red]FAIL[/red]"
        gv_col = f"[green]{r.googlevideo_speed_mbps:.2f} Мбит/с[/green]" if r.googlevideo_ok else "[red]FAIL[/red]"
        no_fake = " [без фейков]" if (r.success and not _strategy_has_fake(item.strategy)) else ""
        detail = (r.stream_host + no_fake) if r.success else r.error[:60]
        table.add_row(item.strategy.get("name", "?"), yt_col, gv_col, f"{r.score:.1f}", detail)

    console.print()
    console.print(table)

    working = [item for item in ranked if item.result.success]
    if not working:
        logger.warning("No strategy passed full youtube+googlevideo deep test.")
        partial = [item for item in ranked if item.result.youtube_ok]
        if partial:
            console.print(
                "[yellow]Полностью потоковый тест не прошла ни одна, но есть частично рабочие (открыли youtube.com).[/yellow]")
            return partial[:top_n]
        return []

    top = working[:top_n]
    winner = top[0]
    logger.info(
        "Winner strategy: %s (no_fake=%s, score=%.2f, speed=%.2f Mbps) | saved top=%s",
        winner.strategy.get("id"),
        not _strategy_has_fake(winner.strategy),
        winner.result.score,
        winner.result.googlevideo_speed_mbps,
        [x.strategy.get("id") for x in top],
    )
    return top


def pick_best_strategy(
        bundle: BundlePaths,
        domains_file: Path,
        strategies_file: Path,
        console: Console,
) -> StrategyBenchmark | None:
    top = pick_top_strategies(bundle, domains_file, strategies_file, console, top_n=1)
    return top[0] if top else None
