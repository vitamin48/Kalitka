from __future__ import annotations

from datetime import datetime

from rich.panel import Panel
from rich.prompt import Prompt

from bench.tester import YouTubeDeepTester
from config.settings import GEO_OUTBOUNDS_FILE, USQUE_LOG_FILE, WARP_CONFIG_FILE, load_state
from core.orchestrator import (
    get_combine_status,
    is_adapter_up,
    is_any_combine_running,
    is_autostart_installed,
    is_geo_updater_installed,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_warp_running,
    is_youtube_running,
    start_telegram_only,
    start_warp_only,
    start_youtube_only,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.process_guard import get_active_foreign_tun_adapters
from core.report_builder import build_diagnostic_report, is_telegram_running
from core.security_check import get_security_status
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import discover_bundle_paths
from geo_refresh import get_geo_clash_alive_status
from modules.telegram import get_tg_proxy_link
from modules.warp import check_warp_via_socks, pick_best_warp_profile, switch_warp_sni_from_top
from ui.geo_ui import handle_geo_settings_submenu
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
)
from ui.shared import (
    CHANNEL_DIRECT_TG_URI,
    CHANNEL_DIRECT_URL,
    CHANNEL_HANDLE,
    CHANNEL_URL,
    console,
    get_active_modules,
    open_channel,
    switch_youtube_strategy_from_top,
)
from ui.warp_ui import apply_warp_sni_change_to_running, handle_services_control_menu


def _usque_log_has_udp_unreachable() -> bool:
    if not USQUE_LOG_FILE.exists():
        return False
    try:
        size = USQUE_LOG_FILE.stat().st_size
        with USQUE_LOG_FILE.open("rb") as f:
            f.seek(max(0, size - 16384))
            tail = f.read().decode("utf-8", errors="replace").lower()
        return "network is unreachable" in tail and "udp" in tail
    except OSError:
        return False


def _ask_report_hours() -> tuple[bool, float | None]:
    """Return (proceed, hours). hours=None means all logs."""
    choice = select_menu(
        title="За какой период собрать логи в отчёт?",
        options=[
            ("all", "Все логи (до 20 МБ)"),
            ("1", "За последний 1 час"),
            ("2", "За последние 2 часа"),
            ("6", "За последние 6 часов"),
            ("24", "За последние 24 часа"),
            ("custom", "Указать другое количество часов..."),
            ("cancel", "Отмена"),
        ],
        default_index=0,
        console=console,
        allow_esc=True,
        esc_value="cancel",
        box_title="ОТЧЁТ",
    )
    if choice == "cancel":
        return False, None
    if choice == "all":
        return True, None
    if choice in ("1", "2", "6", "24"):
        return True, float(choice)

    raw = Prompt.ask("Введите количество последних часов (например, 0.5, 2, 12)", default="2").strip().replace(",", ".")
    try:
        val = float(raw)
        if val <= 0:
            raise ValueError("must be > 0")
        return True, val
    except ValueError:
        console.print("[yellow]Некорректное число часов — сбор отчёта отменён.[/yellow]")
        return False, None


def handle_create_diagnostic_report() -> None:
    proceed, hours = _ask_report_hours()
    if not proceed:
        return

    period_text = f"за последние {hours:g} ч." if hours is not None else "все (до 20 МБ)"
    console.print(f"\n[cyan][*] Собираю обезличенный отчёт диагностики ({period_text})...[/cyan]")
    ok, zip_path, msg = build_diagnostic_report(hours=hours)
    console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
    if not ok or zip_path is None:
        return

    console.print(Panel(
        "Из архива автоматически удалены: имя пользователя Windows, имя ПК, локальные/внешние IP, "
        "URL подписки и ключи прокси-узлов.\n"
        "Файл [bold]warp_config.json[/bold] (приватный ключ) в архив НЕ включён.\n\n"
        f"Отправьте файл в личку канала: [bold yellow]{CHANNEL_DIRECT_URL}[/bold yellow]\n"
        f"Новости и обновления проекта: [bold cyan]{CHANNEL_URL}[/bold cyan] ({CHANNEL_HANDLE})",
        title="[dim]ОТЧЁТ ГОТОВ[/dim]",
        border_style="green",
    ))

    if is_telegram_running():
        if confirm_menu(
                f"Telegram запущен. Открыть чат {CHANNEL_HANDLE} прямо в приложении для отправки архива?",
                default=True,
                console=console,
                subtitle=f"Откроется внутри Telegram ({CHANNEL_DIRECT_TG_URI})",
        ):
            open_channel(direct=True)
    else:
        console.print(
            f"[dim]Запустите Telegram и перетащите файл {zip_path.name} с Рабочего стола в {CHANNEL_DIRECT_URL}[/dim]")
        if confirm_menu(
                f"Открыть ссылку для отправки ({CHANNEL_DIRECT_URL}) сейчас?",
                default=False,
                console=console,
        ):
            open_channel(direct=True)


def run_startup_warp_check() -> None:
    """Read-only WARP health check on startup: warns without auto-restarting."""
    state = load_state()
    modules = get_active_modules(state)
    if "warp" not in modules or not WARP_CONFIG_FILE.exists():
        return
    if not (is_autostart_installed() or is_any_combine_running()):
        return

    u_alive, sb_alive, tun_up = is_warp_running()
    warp_port = int(state.get("warp_socks_port") or 1080)

    if u_alive and sb_alive and tun_up:
        warp_ok, colo, loc, _ = check_warp_via_socks(warp_port, measure_speed=False)
        if warp_ok:
            console.print(
                f"[green][OK] Автопроверка WARP: работает штатно (узел {colo}, {loc}, kalitka-tun активен).[/green]")
            return

    console.print(
        "\n[bold yellow][!] Обнаружен сбой WARP или маршрутов TUN (возможно, включался сторонний VPN).[/bold yellow]")
    console.print(
        "[dim]Вы можете включить или перезапустить WARP в пункте «Управление сервисами» в Главном меню.[/dim]")


def run_diagnostics_wizard() -> str:
    while True:
        console.print("\n" + "=" * 68)
        console.print("[bold cyan]ДИАГНОСТИКА KALITKA И СЕТИ[/bold cyan]")
        console.print("=" * 68)

        state = load_state()
        modules = get_active_modules(state)
        running = get_combine_status()
        console.print(f"  Выбранные сервисы         : [cyan]{', '.join(modules) if modules else 'не выбраны'}[/cyan]")
        console.print(
            f"  Автозапуск (Планировщик)  : {'[green]УСТАНОВЛЕН[/green]' if is_autostart_installed() else '[dim]НЕТ[/dim]'}")
        if "geo" in modules:
            console.print(
                f"  Автообновление Геоблока   : {'[green]УСТАНОВЛЕНО[/green]' if is_geo_updater_installed() else '[dim]НЕТ[/dim]'}")
        for bname, pids in running.items():
            console.print(f"  Процесс {bname:<16}: " + (
                f"[green]РАБОТАЕТ (PID {pids})[/green]" if pids else "[dim]остановлен[/dim]"))

        sec = get_security_status()
        sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
        console.print(f"  Smart App Control         : [{sac_color}]{sec.sac_label}[/{sac_color}]")

        foreign_tuns = get_active_foreign_tun_adapters()
        if foreign_tuns:
            console.print(f"  [yellow]Активный сторонний VPN TUN: {', '.join(n for n, _ in foreign_tuns)}[/yellow]")

        stopped_services: list[str] = []
        if "youtube" in modules and not is_youtube_running():
            stopped_services.append("youtube")
        if "telegram" in modules and not is_telegram_proxy_running():
            stopped_services.append("telegram")
        if "warp" in modules and not is_warp_fully_up():
            stopped_services.append("warp")

        dns_ok = ensure_dns_ready()
        any_failed = (not dns_ok) or bool(stopped_services)

        if "youtube" in modules and dns_ok:
            if not is_youtube_running():
                console.print("\n[yellow][!] YouTube (winws2.exe) сейчас остановлен — тест пропущен.[/yellow]")
            else:
                console.print("\n[cyan]Проверка YouTube...[/cyan]")
                res = YouTubeDeepTester().run_deep_test()
                if res.success:
                    console.print(
                        f"  [green][OK][/green] YouTube: {res.youtube_ms:.0f} мс | googlevideo: {res.googlevideo_speed_mbps:.2f} Мбит/с")
                else:
                    console.print(f"  [red][FAIL][/red] YouTube: {res.error}")
                    if "protocol version" in (res.error or "").lower():
                        console.print(
                            "  [yellow][i] Ошибка TLSV1_ALERT_PROTOCOL_VERSION часто вызвана фейк-пакетами рядом с TUN/DPI — "
                            "попробуйте переключить стратегию YouTube из топ-3 (лучше без фейков).[/yellow]"
                        )
                    any_failed = True

        # Discord temporarily disabled
        # if "discord" in modules and dns_ok:
        #     dc_ok, dc_ms, dc_err = check_discord_reachable()

        if "telegram" in modules:
            port = int(state.get("tg_port") or 1443)
            alive = is_telegram_proxy_running()
            link = get_tg_proxy_link(port, str(state.get("tg_secret") or ""))
            console.print(
                f"  [{'green' if alive else 'yellow'}][{'OK' if alive else 'STOP'}][/{'green' if alive else 'yellow'}] Telegram WS proxy 127.0.0.1:{port}")
            console.print(f"  [dim]Ссылка прокси: {link}[/dim]")
            if "warp" in modules:
                console.print(
                    "  [dim]DC2/DC4 идут через tg-ws-proxy; прямой трафик/звонки Telegram направлены через WARP.[/dim]")
        elif "warp" in modules:
            console.print(
                "  [dim]Telegram (чаты, медиа и звонки) автоматически направлен через WARP без локального прокси.[/dim]")

        if "warp" in modules:
            wport = int(state.get("warp_socks_port") or 1080)
            cur_sni = str(state.get("warp_sni") or "?")
            top3 = list(state.get("warp_top_snis") or [])
            top_txt = ", ".join(str(x.get("sni")) for x in top3) if top3 else "нет"
            tun_txt = "[green]Up[/green]" if is_adapter_up("kalitka-tun") else "[red]Down[/red]"
            console.print(f"  [dim]WARP SNI: {cur_sni} | Топ-3: {top_txt} | Адаптер kalitka-tun:[/dim] {tun_txt}")
            if not is_warp_fully_up():
                console.print("  [yellow][!] WARP сейчас не запущен.[/yellow]")
            else:
                wok, colo, loc, mbps = check_warp_via_socks(wport, measure_speed=True)
                if wok:
                    console.print(
                        f"  [green][OK][/green] WARP SOCKS5 (127.0.0.1:{wport}): colo={colo} loc={loc} | {mbps:.2f} Мбит/с")
                else:
                    console.print(f"  [red][FAIL][/red] WARP SOCKS5 (127.0.0.1:{wport}) не отвечает.")
                    any_failed = True
            if _usque_log_has_udp_unreachable():
                console.print(
                    "  [dim][i] В usque.log зафиксирован известный баг UDP SOCKS5 (usque#151); "
                    "для сайтов WARP QUIC UDP/443 уже отключается автоматически (TCP HTTP/2).[/dim]"
                )

        if "geo" in modules:
            ok_cnt = int(state.get("geo_last_ok_count") or 0)
            tot_cnt = int(state.get("geo_last_total_count") or 0)
            last_ts = float(state.get("geo_last_updated") or 0.0)
            last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m %H:%M") if last_ts > 0 else "никогда"
            if not GEO_OUTBOUNDS_FILE.exists() or ok_cnt == 0:
                console.print("  [yellow][!] Геоблок: узлы подписки ещё не отобраны.[/yellow]")
                any_failed = True
            else:
                console.print(
                    f"  [dim]Геоблок (geo-out): сохранено {ok_cnt} из {tot_cnt} | Обновлено: {last_str}[/dim]")
                if running.get("sing-box.exe"):
                    api_ok, alive, tested = get_geo_clash_alive_status(state)
                    if api_ok and tested > 0:
                        color = "green" if alive > 0 else "red"
                        console.print(
                            f"  [{color}][{'OK' if alive > 0 else 'FAIL'}][/{color}] Clash API geo-out: живых {alive} из {tested}")
                        if alive == 0:
                            any_failed = True
                    elif api_ok:
                        console.print("  [dim]Clash API geo-out: urltest ещё не завершил первую проверку.[/dim]")

        opts: list[tuple[str, str]] = []
        if stopped_services:
            opts.append(("start_stopped", f"Запустить остановленные сервисы ({', '.join(stopped_services)})"))
        if "youtube" in modules and state.get("youtube_top_strategies"):
            opts.append(("switch_yt", "Быстро переключить стратегию YouTube из сохранённых (топ-3)"))
        opts.append(("report", "Собрать обезличенный отчёт (.zip) для разработчика"))
        opts.append(("services_ctrl", "Управление сервисами (вкл/выкл YouTube, Telegram, WARP)"))
        if "geo" in modules:
            opts.append(("geo_ctrl", "Геоблок / Подписка (обновить узлы, топ-15, domains_geo.txt)"))
        if "warp" in modules:
            if state.get("warp_top_snis"):
                opts.append(("switch_sni", "Быстро переключить SNI WARP из сохранённых (топ-3)"))
            opts.append(("repick_warp", "Переподбрать SNI WARP заново (полный замер)"))

        opts.append(("open_channel", f"Открыть Telegram-канал {CHANNEL_HANDLE}"))

        if any_failed:
            opts.extend([
                ("auto", "Запустить быструю настройку заново"),
                ("settings", "Открыть Настройки"),
                ("home", "Вернуться в стартовое меню"),
            ])
            nxt = select_menu(
                title="Обнаружены проблемы. Выберите дальнейшее действие:",
                options=opts,
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="home",
                box_title="ДИАГНОСТИКА",
            )
        else:
            console.print("\n[bold green][OK] Все активные проверки пройдены![/bold green]")
            opts.extend([
                ("home", "Вернуться в стартовое меню"),
                ("settings", "Открыть Настройки"),
            ])
            nxt = select_menu(
                title="Выберите действие после диагностики:",
                options=opts,
                default_index=len(opts) - 2,
                console=console,
                allow_esc=True,
                esc_value="home",
                box_title="ДИАГНОСТИКА",
            )

        if nxt == "start_stopped":
            if "warp" in stopped_services and not ensure_no_active_foreign_tun():
                continue
            if "youtube" in stopped_services and not ensure_no_competitors(allow_own_winws2=False,
                                                                           interactive_kill=True):
                continue
            bundle = discover_bundle_paths()
            if "youtube" in stopped_services:
                ok, msg = start_youtube_only(bundle)
                console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            if "telegram" in stopped_services:
                ok, msg = start_telegram_only()
                console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            if "warp" in stopped_services:
                ok, msg = start_warp_only(modules)
                console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            continue

        if nxt == "switch_yt":
            ok, msg = switch_youtube_strategy_from_top()
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                bundle = discover_bundle_paths()
                update_autostart_scripts_if_installed(bundle, modules)
                if confirm_menu("Перезапустить YouTube (winws2.exe) с новой стратегией прямо сейчас?",
                                default=True, console=console):
                    stop_youtube_only()
                    s_ok, s_msg = start_youtube_only(bundle)
                    console.print(f"[{'green' if s_ok else 'red'}]{s_msg}[/{'green' if s_ok else 'red'}]")
            continue

        if nxt == "report":
            handle_create_diagnostic_report()
            pause_enter(console, "Нажмите Enter для возврата...")
            continue
        if nxt == "open_channel":
            open_channel(direct=False)
            continue
        if nxt == "services_ctrl":
            handle_services_control_menu()
            continue
        if nxt == "geo_ctrl":
            handle_geo_settings_submenu()
            continue
        if nxt == "switch_sni":
            ok, msg = switch_warp_sni_from_top(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                apply_warp_sni_change_to_running(modules)
            continue
        if nxt == "repick_warp":
            stop_warp_only()
            if ensure_no_vpn_conflicts():
                pick_best_warp_profile(console)
                apply_warp_sni_change_to_running(modules)
            continue
        return nxt
