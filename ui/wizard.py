from __future__ import annotations

import logging
import time

from rich.panel import Panel

from bench.auto_picker import pick_top_strategies
from bench.circular import test_circular_strategy
from bench.tester import YouTubeDeepTester
from config.settings import (
    RUNTIME_DOMAINS_GEO,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_STRATEGIES_FILE,
    load_state,
    save_state,
)
from core.orchestrator import (
    install_combine_autostart,
    is_any_combine_running,
    start_combine_foreground,
    start_youtube_only,
    stop_all_combine_processes,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.security_check import get_security_status
from core.service import get_service_status, stop_and_delete_service
from core.shortcut import create_shortcuts, has_all_shortcuts
from core.ui_widgets import offer_open_tg_link, select_menu
from core.updater import BundlePaths, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import configure_telegram_module, get_tg_proxy_link
from modules.warp import ensure_warp_registered, pick_best_warp_profile
from ui.geo_ui import run_geo_setup_flow
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    ensure_sac_allows_execution,
    prepare_module_binaries,
)
from ui.shared import (
    CHANNEL_HANDLE,
    CHANNEL_URL,
    console,
    get_active_modules,
    needs_winws2,
    open_channel,
    save_youtube_strategy_state,
    select_modules_menu,
    serialize_youtube_strategy_entry,
)

logger = logging.getLogger(__name__)


def _verify_youtube_with_singbox(bundle: BundlePaths | None, modules: list[str]) -> None:
    """Quick post-start YouTube check alongside kalitka-tun; auto-fallbacks across saved top-3 if needed."""
    if "youtube" not in modules or "warp" not in modules:
        return

    tester = YouTubeDeepTester()
    time.sleep(1.5)
    ok, status, ms, err = tester._check_youtube_page()
    if ok:
        console.print(f"[green][OK] Совместная проверка YouTube + WARP (TUN): {ms:.0f} мс (HTTP {status}).[/green]")
        return

    console.print(f"[yellow][!] После запуска WARP TUN проверка YouTube не прошла: {err}[/yellow]")
    logger.warning("Post-start YouTube+TUN probe failed: %s", err)

    state = load_state()
    cur_id = str(state.get("selected_strategy_id") or "")
    top3 = list(state.get("youtube_top_strategies") or [])
    alternatives = [entry for entry in top3 if str(entry.get("id") or "") != cur_id]
    if not alternatives:
        console.print(
            "[dim]Запасные стратегии в топ-3 отсутствуют — при необходимости переподберите в Настройках.[/dim]")
        return

    for alt in alternatives:
        alt_name = str(alt.get("name") or alt.get("id"))
        console.print(f"[cyan][*] Пробую запасную стратегию YouTube из топ-3: {alt_name}...[/cyan]")
        save_youtube_strategy_state(
            state,
            strategy_id=str(alt.get("id") or "catalog"),
            strategy_name=alt_name,
            tcp_args=alt.get("tcp_args") or [],
            udp_args=alt.get("udp_args") or [],
            raw_args=alt.get("raw_args") or [],
            speed_mbps=float(alt.get("speed_mbps") or 0.0),
            mode="catalog",
        )
        stop_youtube_only()
        s_ok, _ = start_youtube_only(bundle)
        if not s_ok:
            continue
        time.sleep(1.2)
        yt_ok, _, yt_ms, yt_err = tester._check_youtube_page()
        if yt_ok:
            update_autostart_scripts_if_installed(bundle, modules)
            console.print(
                f"[bold green][OK] YouTube заработал рядом с WARP TUN на стратегии '{alt_name}' ({yt_ms:.0f} мс)![/bold green]"
            )
            logger.info("Auto-switched YouTube strategy alongside TUN to %s", alt_name)
            return
        console.print(f"  [dim][FAIL] {yt_err}[/dim]")

    console.print(
        "[yellow][!] Ни одна стратегия из топ-3 не прошла проверку рядом с WARP TUN — проверьте Диагностику.[/yellow]")


def run_foreground_combine(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    if "warp" in enabled_modules or needs_winws2(enabled_modules):
        if not ensure_no_active_foreign_tun():
            return
    if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
        return

    state = load_state()
    console.print(f"\n[cyan]Запуск модулей:[/cyan] [bold]{', '.join(enabled_modules)}[/bold]")
    stop_all_combine_processes()
    procs = start_combine_foreground(bundle, enabled_modules)

    if "telegram" in enabled_modules:
        link = get_tg_proxy_link(int(state.get("tg_port") or 1443), str(state.get("tg_secret") or ""))
        offer_open_tg_link(link, console, delay_sec=1.5)

    console.print("[dim]Kalitka работает. Для остановки всех модулей нажмите Ctrl+C.[/dim]")
    try:
        while any(p.poll() is None for p in procs):
            time.sleep(0.6)
    except KeyboardInterrupt:
        console.print("\n[yellow]Останавливаю все модули Kalitka...[/yellow]")
    finally:
        stop_all_combine_processes()
        console.print("[green][OK] Все модули остановлены.[/green]")


def ask_after_finish(autostart_active: bool, modules: list[str]) -> str:
    if autostart_active:
        warp_tip = (
            "\n\n[yellow]Совет по работе со сторонними VPN:[/yellow] перед включением Happ/другого VPN\n"
            "можно остановить WARP в «Управлении сервисами» Главного меню,\n"
            "а после отключения VPN — там же снова включить WARP."
            if "warp" in modules
            else ""
        )
        geo_tip = (
            "\n[cyan]Автообновление подписки Геоблока:[/cyan] задача KalitkaGeoUpdater проверяет узлы каждые 5 мин "
            "и обновляет топ-15 раз в час."
            if "geo" in modules
            else ""
        )
        console.print(Panel(
            f"[bold green]ВСЁ УСПЕШНО НАСТРОЕНО И ЗАПУЩЕНО В ФОНЕ![/bold green]\n"
            f"Активные модули: [cyan]{', '.join(modules)}[/cyan]\n"
            "Программу можно смело закрывать — модули работают прямо сейчас\n"
            "и будут запускаться автоматически после каждой перезагрузки ПК."
            + warp_tip
            + geo_tip
            + f"\n\n[cyan]Если Kalitka помогла[/cyan] — подпишитесь на канал новостей и обновлений,\n"
              f"это лучшая благодарность: [bold yellow]{CHANNEL_URL}[/bold yellow] ({CHANNEL_HANDLE})",
            border_style="green",
        ))
        exit_label = "Выйти (программа закроется, модули ПРОДОЛЖАТ работать в фоне)"
    else:
        console.print(f"\n[dim]Разовый запуск остановлен — фоновая служба не установлена. Новости: {CHANNEL_URL}[/dim]")
        exit_label = "Выйти (модули сейчас остановлены)"

    while True:
        choice = select_menu(
            title="Что делаем дальше?",
            options=[
                ("exit", exit_label),
                ("open_channel", f"Открыть Telegram-канал {CHANNEL_HANDLE} (новости и обновления)"),
                ("home", "Вернуться в стартовое меню"),
                ("settings", "Открыть Настройки"),
            ],
            default_index=0,
            console=console,
            allow_esc=True,
            esc_value="home",
            box_title="МЕНЮ",
        )
        if choice == "open_channel":
            open_channel(direct=False)
            continue
        return choice


def run_automatic_wizard() -> str:
    console.print("\n" + "=" * 68)
    console.print("[bold cyan]БЫСТРАЯ НАСТРОЙКА KALITKA (ПОШАГОВО)[/bold cyan]")
    console.print("=" * 68)

    state = load_state()
    modules = select_modules_menu(get_active_modules(state))
    if "geo" in modules and "warp" not in modules:
        modules.append("warp")
    state["enabled_modules"] = modules
    save_state(state)

    if needs_winws2(modules):
        sec = get_security_status()
        if not ensure_sac_allows_execution(sec, strict_auto=True):
            return "home"

    _, svc_run, _ = get_service_status()
    if svc_run:
        stop_and_delete_service()
    if is_any_combine_running():
        stop_all_combine_processes()

    if needs_winws2(modules) or "warp" in modules or "geo" in modules:
        if not ensure_no_vpn_conflicts():
            return "home"
        if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
            return "home"
        if not ensure_dns_ready():
            return "home"

    console.print("\n[bold white]Скачивание только выбранных компонентов...[/bold white]")
    bundle = prepare_module_binaries(modules, force=False)

    # 1. YouTube (Zapret 2)
    if "youtube" in modules:
        if bundle is None:
            console.print("[red]Не удалось загрузить zapret-win-bundle для YouTube.[/red]")
            return "home"
        console.print("\n[bold cyan]=== Настройка модуля: YouTube (Zapret 2) ===[/bold cyan]")
        top_benchmarks = pick_top_strategies(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console, top_n=3)
        winner = top_benchmarks[0] if top_benchmarks else None
        state = load_state()
        yt_configured = False
        if winner and winner.result.success:
            top_entries = [
                serialize_youtube_strategy_entry(
                    strategy_id=item.strategy.get("id", "catalog"),
                    strategy_name=item.strategy.get("name", "catalog"),
                    tcp_args=item.strategy.get("tcp_args", []),
                    udp_args=item.strategy.get("udp_args", []),
                    raw_args=[],
                    speed_mbps=item.result.googlevideo_speed_mbps,
                )
                for item in top_benchmarks
            ]
            save_youtube_strategy_state(
                state,
                strategy_id=winner.strategy.get("id", "catalog"),
                strategy_name=winner.strategy.get("name", "catalog"),
                tcp_args=winner.strategy.get("tcp_args", []),
                udp_args=winner.strategy.get("udp_args", []),
                raw_args=[],
                speed_mbps=winner.result.googlevideo_speed_mbps,
                mode="catalog",
                top_strategies=top_entries,
            )
            yt_configured = True
        else:
            console.print("[yellow]Одиночная стратегия не прошла полный тест — пробую оркестратор circular...[/yellow]")
            raw_args, circ_res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
            if circ_res.success:
                save_youtube_strategy_state(
                    state,
                    strategy_id="circular",
                    strategy_name="Circular Orchestrator (5 стратегий)",
                    tcp_args=[],
                    udp_args=[],
                    raw_args=raw_args,
                    speed_mbps=circ_res.googlevideo_speed_mbps,
                    mode="circular",
                    top_strategies=[],
                )
                yt_configured = True
            elif winner and winner.result.youtube_ok:
                console.print(
                    "[yellow][!] Полный тест видеопотока не прошёл, сохраняю частично рабочую стратегию "
                    "(открывает youtube.com).[/yellow]"
                )
                save_youtube_strategy_state(
                    state,
                    strategy_id=winner.strategy.get("id", "catalog"),
                    strategy_name=winner.strategy.get("name", "catalog"),
                    tcp_args=winner.strategy.get("tcp_args", []),
                    udp_args=winner.strategy.get("udp_args", []),
                    raw_args=[],
                    mode="catalog",
                    top_strategies=[],
                )
                yt_configured = True

        if not yt_configured:
            console.print(Panel(
                "[bold yellow]Не удалось автоматически подобрать рабочую стратегию для YouTube.[/bold yellow]\n"
                "Ни одна стратегия из каталога и оркестратор circular не прошли проверку.\n"
                "Попробуйте глубокий анализ [bold]blockcheck2[/bold] в «Настройках → Подобрать стратегию YouTube».",
                title="[dim]YOUTUBE[/dim]",
                border_style="yellow",
            ))
            yt_opts: list[tuple[str, str]] = []
            if len(modules) > 1:
                yt_opts.append(("skip_yt", "Продолжить без YouTube (настроить остальные выбранные модули)"))
            yt_opts.extend([
                ("settings", "Перейти в Настройки (запустить blockcheck2)"),
                ("home", "Вернуться в стартовое меню"),
            ])
            yt_choice = select_menu(
                title="Как поступить с модулем YouTube?",
                options=yt_opts,
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="home",
                box_title="МЕНЮ",
            )
            if yt_choice == "skip_yt":
                modules = [m for m in modules if m != "youtube"]
                state = load_state()
                state["enabled_modules"] = modules
                save_state(state)
                console.print("[yellow]Модуль YouTube пропущен в этой настройке.[/yellow]")
            else:
                return yt_choice

    # 2. Discord (временно отключён)
    # if "discord" in modules: ...

    # 3. Telegram (tg-ws-proxy-rs)
    if "telegram" in modules:
        console.print("\n[bold cyan]=== Настройка модуля: Telegram (tg-ws-proxy-rs) ===[/bold cyan]")
        if "warp" in modules:
            console.print(
                "[cyan]Режим связки:[/cyan] чаты и медиа через локальный прокси (127.0.0.1:1443), а UDP-звонки автоматически пойдут через WARP!")
            console.print(
                "[dim]Совет в Telegram: Настройки → Конфиденциальность → Звонки → Peer-to-Peer → «Никогда».[/dim]")
        else:
            console.print(
                "[dim]Важно: локальный MTProto-прокси (127.0.0.1:1443) ускоряет сообщения и медиа. Без WARP звонки не работают.[/dim]")
        tg_ok, tg_msg = configure_telegram_module(console)
        console.print(f"[{'green' if tg_ok else 'yellow'}]{tg_msg}[/{'green' if tg_ok else 'yellow'}]")

    # 4. Cloudflare WARP (usque + sing-box)
    if "warp" in modules:
        console.print("\n[bold cyan]=== Настройка модуля: Cloudflare WARP (usque + sing-box TUN) ===[/bold cyan]")
        if ensure_warp_registered(bundle, console):
            best_warp = pick_best_warp_profile(console)
            if not best_warp:
                console.print("[red]Не удалось подобрать рабочий SNI для WARP.[/red]")
            state = load_state()
            geosites = ["russia_inside"]
            state["warp_geosites"] = geosites
            save_state(state)

            console.print(
                f"[cyan]В WARP направляются общий список заблокированных в РФ (russia_inside) и ваш файл:[/cyan]\n"
                f"  [bold]{RUNTIME_DOMAINS_WARP}[/bold]\n"
                f"[dim](Расширенные geosite-списки можно изменить в разделе «Настройки» -> «Cloudflare WARP»).[/dim]"
            )
            if "telegram" not in modules:
                console.print(
                    "[cyan]Модуль Telegram не выбран — весь трафик Telegram (чаты, медиа и звонки) автоматически направлен через WARP без настройки прокси![/cyan]")

            _, rs_warnings = download_selected_rulesets(geosites, console=console)
            for w in rs_warnings:
                console.print(f"  [yellow]! {w}[/yellow]")

            cfg_path = write_singbox_config(state, modules)
            sb_ok, sb_msg = validate_singbox_config(cfg_path)
            if sb_ok:
                console.print("[green][OK] Конфигурация sing-box TUN проверена успешно![/green]")
            else:
                console.print(f"[red]Ошибка конфигурации sing-box: {sb_msg}[/red]")

    # 5. Geoblock / Own Subscription (VLESS etc. paired with WARP)
    if "geo" in modules:
        console.print("\n[bold cyan]=== Настройка модуля: Геоблок / Своя подписка ===[/bold cyan]")
        console.print(f"[dim]Ручной список доменов: {RUNTIME_DOMAINS_GEO}[/dim]")
        geo_ok = run_geo_setup_flow(modules, ask_sources=True)
        if not geo_ok:
            console.print(
                "[yellow][!] Модуль Геоблок пока не настроен (можно задать подписку позже в «Настройки → Геоблок»).[/yellow]"
            )

    # Автоматическое создание ярлыков без вопроса, ТОЛЬКО если хотя бы одного ещё нет
    console.print("\n" + "=" * 68)
    console.print(f"[bold green]Выбранные модули настроены: {', '.join(modules)}[/bold green]")
    console.print("=" * 68)

    if not has_all_shortcuts():
        sc_ok, sc_msgs = create_shortcuts()
        for m in sc_msgs:
            console.print(f"  [{'green' if sc_ok else 'yellow'}]{m}[/{'green' if sc_ok else 'yellow'}]")
    else:
        logger.info("Shortcuts already exist, skipping automatic creation.")
        console.print("  [dim]Ярлыки Kalitka уже существуют (пересоздать можно в «Настройки → Ярлыки»).[/dim]")

    act = select_menu(
        title="Установить автозапуск после перезагрузки?",
        options=[
            ("autostart", "Да — установить в Планировщик заданий и сразу запустить в фоне (рекомендуется)"),
            ("foreground", "Нет — запустить только сейчас в этом окне"),
            ("settings", "Перейти в Настройки"),
        ],
        default_index=0,
        console=console,
        subtitle="Скрытый режим с правильным порядком старта: winws2 → tg-ws-proxy → usque → sing-box.",
        allow_esc=True,
        esc_value="home",
        box_title="МЕНЮ",
    )

    if act == "autostart":
        ok, msg = install_combine_autostart(bundle, modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            _verify_youtube_with_singbox(bundle, modules)
        if ok and "telegram" in modules:
            st = load_state()
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            offer_open_tg_link(link, console, delay_sec=0.0)
        return ask_after_finish(autostart_active=ok, modules=modules)

    if act == "foreground":
        run_foreground_combine(bundle, modules)
        return ask_after_finish(autostart_active=False, modules=modules)

    if act == "settings":
        return "settings"

    return "home"
