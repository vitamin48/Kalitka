from __future__ import annotations

from datetime import datetime

from rich.panel import Panel
from rich.prompt import Prompt

from bench.tester import YouTubeDeepTester
from config.settings import COMBO_TUNNEL_MODES, GEO_OUTBOUNDS_FILE, USQUE_LOG_FILE, WARP_CONFIG_FILE, load_state
from core.dns_helper import diagnose_youtube_dns
from core.orchestrator import (
    get_active_tunnel,
    get_combine_status,
    is_adapter_up,
    is_any_combine_running,
    is_autostart_installed,
    is_combo_running,
    is_geo_running,
    is_geo_updater_installed,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_warp_running,
    is_watchdog_running,
    is_youtube_running,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.process_guard import get_active_foreign_tun_adapters
from core.report_builder import build_diagnostic_report, is_telegram_running
from core.security_check import get_security_status
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from geo_refresh import get_geo_clash_alive_status
from modules.telegram import get_tg_proxy_link
from modules.warp import check_warp_via_socks
from tunnel_watchdog import read_tunnel_status
from ui.shared import (
    ALL_SERVICE_IDS,
    CHANNEL_DIRECT_TG_URI,
    CHANNEL_DIRECT_URL,
    CHANNEL_HANDLE,
    CHANNEL_URL,
    GEO_MODE_SHORT,
    SERVICE_DISPLAY_NAMES,
    TUNNEL_MODE_SHORT,
    console,
    format_combo_status_summary,
    format_service_status_markup,
    get_active_modules,
    get_service_status,
    open_channel,
)


def _read_usque_log_tail(max_bytes: int = 16384) -> str:
    if not USQUE_LOG_FILE.exists():
        return ""
    try:
        size = USQUE_LOG_FILE.stat().st_size
        with USQUE_LOG_FILE.open("rb") as f:
            f.seek(max(0, size - max_bytes))
            return f.read().decode("utf-8", errors="replace").lower()
    except OSError:
        return ""


def _usque_log_has_udp_unreachable() -> bool:
    tail = _read_usque_log_tail()
    return "network is unreachable" in tail and "udp" in tail


def _usque_log_has_masque_timeout() -> bool:
    """Return True if usque.log ends with an unresolved MASQUE timeout/disconnect."""
    tail = _read_usque_log_tail()
    if not tail:
        return False
    last_connected = tail.rfind("connected to masque server")
    last_timeout = max(
        tail.rfind("failed to dial connect-ip: timeout: no recent network activity"),
        tail.rfind("tunnel connection lost"),
    )
    return last_timeout != -1 and last_timeout > last_connected


def _print_usque_log_hints() -> None:
    if _usque_log_has_masque_timeout():
        console.print(
            "  [yellow][i] В usque.log зафиксирован таймаут/зависание MASQUE (HTTP/3). "
            "Попробуйте переключить SNI из топ-3 или переподбрать SNI (возможен фолбэк на HTTP/2) "
            "в «Настройки → Другое».[/yellow]"
        )
    if _usque_log_has_udp_unreachable():
        console.print(
            "  [dim][i] В usque.log зафиксирован известный баг UDP SOCKS5 (usque#151); "
            "для сайтов WARP QUIC UDP/443 уже отключается автоматически (TCP HTTP/2).[/dim]"
        )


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
        "Из архива автоматически удалены: имя пользователя, имя ПК, локальные/внешние IP, "
        "URL подписки и ключи прокси-узлов.\n"
        "Файл [bold]warp_config.json[/bold] (приватный ключ) в архив НЕ включён.\n"
        "В корень архива добавлен компактный [bold]errors_digest.txt[/bold].\n\n"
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
            f"[dim]Запустите Telegram и перетащите файл {zip_path} в {CHANNEL_DIRECT_URL}[/dim]")
        if confirm_menu(
                f"Открыть ссылку для отправки ({CHANNEL_DIRECT_URL}) сейчас?",
                default=False,
                console=console,
        ):
            open_channel(direct=True)


def run_startup_warp_check() -> None:
    """Read-only WARP/combo health check on startup: warns without auto-restarting."""
    state = load_state()
    modules = get_active_modules(state)
    tunnel = get_active_tunnel(state)
    if tunnel not in ("warp", *COMBO_TUNNEL_MODES):
        return
    if "warp" not in modules or not WARP_CONFIG_FILE.exists():
        return
    if not (is_autostart_installed() or is_any_combine_running()):
        return

    u_alive, sb_alive, tun_up = is_warp_running()
    warp_port = int(state.get("warp_socks_port") or 1080)

    if u_alive and sb_alive and tun_up:
        if tunnel in COMBO_TUNNEL_MODES:
            console.print(
                f"[green][OK] Автопроверка связки ({TUNNEL_MODE_SHORT.get(tunnel, tunnel)}):[/green] "
                f"{format_combo_status_summary(state)}"
            )
            return
        warp_ok, colo, loc, _ = check_warp_via_socks(warp_port, measure_speed=False)
        if warp_ok:
            console.print(
                f"[green][OK] Автопроверка WARP: работает штатно (узел {colo}, {loc}, kalitka-tun активен).[/green]")
            return

    console.print(
        "\n[bold yellow][!] Обнаружен сбой WARP или маршрутов TUN (возможно, включался сторонний VPN).[/bold yellow]")
    console.print(
        "[dim]Вы можете включить или перезапустить WARP/связку в пункте «Управление сервисами» в Главном меню.[/dim]")


def _run_readonly_diagnostics() -> None:
    """Run read-only diagnostics with no interactive prompts or post-check action menus."""
    console.print("\n" + "=" * 68)
    console.print("[bold cyan]РЕЗУЛЬТАТЫ ДИАГНОСТИКИ KALITKA И СЕТИ[/bold cyan]")
    console.print("=" * 68)

    state = load_state()
    modules = get_active_modules(state)
    running = get_combine_status()
    active_tunnel = get_active_tunnel(state)

    status_summary = [
        f"{SERVICE_DISPLAY_NAMES[mid]}: {format_service_status_markup(get_service_status(mid, state))}"
        for mid in ALL_SERVICE_IDS
    ]
    console.print("  Сервисы                   : " + " | ".join(status_summary))
    console.print(f"  Режим туннеля             : [cyan]{TUNNEL_MODE_SHORT.get(active_tunnel, 'не задан')}[/cyan]")
    console.print(
        f"  Автозапуск                : {'[green]УСТАНОВЛЕН[/green]' if is_autostart_installed() else '[dim]НЕТ[/dim]'}")
    if "geo" in modules:
        console.print(
            f"  Автообновление Подписки   : {'[green]УСТАНОВЛЕНО[/green]' if is_geo_updater_installed() else '[dim]НЕТ[/dim]'}")
    for bname, pids in running.items():
        console.print(f"  Процесс {bname:<16}: " + (
            f"[green]РАБОТАЕТ (PID {pids})[/green]" if pids else "[dim]остановлен[/dim]"))
    if active_tunnel in COMBO_TUNNEL_MODES:
        wd_ok = is_watchdog_running()
        console.print(
            f"  Watchdog связки           : {'[green]РАБОТАЕТ[/green]' if wd_ok else '[red]ОСТАНОВЛЕН[/red]'}")

    sec = get_security_status()
    if IS_WINDOWS:
        sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
        console.print(f"  Smart App Control         : [{sac_color}]{sec.sac_label}[/{sac_color}]")
    else:
        env_color = "yellow" if sec.linux_issues else "green"
        console.print(f"  Среда Linux               : [{env_color}]{sec.sac_label}[/{env_color}]")

    foreign_tuns = get_active_foreign_tun_adapters()
    if foreign_tuns:
        console.print(f"  [yellow]Сторонний VPN/LAN TUN     : {', '.join(n for n, _ in foreign_tuns)}[/yellow]")

    any_failed = False

    # Read-only DNS check (no interactive DoH/adapter prompts)
    diag = diagnose_youtube_dns("www.youtube.com")
    if diag.ok:
        console.print(f"  [green][OK][/green] Системный DNS чист: www.youtube.com -> {', '.join(diag.system_ips[:2])}")
    elif diag.is_spoofed:
        console.print(f"  [red][FAIL][/red] Подмена DNS: {diag.error}")
        any_failed = True
    elif diag.dns_blocked:
        console.print(f"  [red][FAIL][/red] DNS блокирует/не разрешает домен: {diag.error}")
        any_failed = True
    else:
        console.print(f"  [red][FAIL][/red] Системный DNS не отвечает: {diag.error}")
        any_failed = True

    dpi_name = "nfqws2" if IS_LINUX else "winws2.exe"
    if "youtube" in modules and diag.ok:
        if not is_youtube_running():
            console.print(f"\n  [yellow][STOP][/yellow] YouTube ({dpi_name}) сейчас остановлен — тест пропущен.")
            any_failed = True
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
                        "попробуйте переключить стратегию YouTube в «Настройки → Другое».[/yellow]"
                    )
                any_failed = True

    if "telegram" in modules:
        port = int(state.get("tg_port") or 1443)
        alive = is_telegram_proxy_running()
        link = get_tg_proxy_link(port, str(state.get("tg_secret") or ""))
        console.print(
            f"  [{'green' if alive else 'yellow'}][{'OK' if alive else 'STOP'}][/{'green' if alive else 'yellow'}] Telegram WS proxy 127.0.0.1:{port}")
        console.print(f"  [dim]Ссылка прокси: {link}[/dim]")
        if not alive:
            any_failed = True

    if active_tunnel in COMBO_TUNNEL_MODES:
        ts = read_tunnel_status()
        console.print(f"  [dim]Связка (режим Б):[/dim] {format_combo_status_summary(state)}")
        if ts.get("last_switch_reason"):
            console.print(f"  [dim]Последнее переключение: {ts.get('last_switch_reason')}[/dim]")
        if ts.get("geo_active_node"):
            console.print(f"  [dim]Активный узел Подписки: {ts.get('geo_active_node')}[/dim]")
        if not is_combo_running(state):
            console.print("  [yellow][STOP][/yellow] Связка сейчас не запущена.")
            any_failed = True
        else:
            if not is_watchdog_running():
                any_failed = True
            wport = int(state.get("warp_socks_port") or 1080)
            wok, colo, loc, mbps = check_warp_via_socks(wport, measure_speed=True)
            if wok:
                console.print(
                    f"  [green][OK][/green] WARP SOCKS5 (127.0.0.1:{wport}): colo={colo} loc={loc} | {mbps:.2f} Мбит/с")
            else:
                console.print(f"  [yellow][!][/yellow] WARP SOCKS5 (127.0.0.1:{wport}) не отвечает.")
            api_ok, alive, tested = get_geo_clash_alive_status(state)
            if api_ok and tested > 0:
                color = "green" if alive > 0 else "yellow"
                console.print(
                    f"  [{color}][{'OK' if alive > 0 else '!'}][/{color}] Серверы Подписки: живых {alive} из {tested}")
            if not wok and (not api_ok or (tested > 0 and alive == 0)):
                any_failed = True
        _print_usque_log_hints()

    elif "warp" in modules and active_tunnel == "warp":
        wport = int(state.get("warp_socks_port") or 1080)
        cur_sni = str(state.get("warp_sni") or "?")
        top3 = list(state.get("warp_top_snis") or [])
        top_txt = ", ".join(str(x.get("sni")) for x in top3) if top3 else "нет"
        tun_txt = "[green]Up[/green]" if is_adapter_up("kalitka-tun") else "[red]Down[/red]"
        console.print(f"  [dim]WARP SNI: {cur_sni} | Топ-3: {top_txt} | Адаптер kalitka-tun:[/dim] {tun_txt}")
        if not is_warp_fully_up():
            console.print("  [yellow][STOP][/yellow] WARP сейчас не запущен.")
            any_failed = True
        else:
            wok, colo, loc, mbps = check_warp_via_socks(wport, measure_speed=True)
            if wok:
                console.print(
                    f"  [green][OK][/green] WARP SOCKS5 (127.0.0.1:{wport}): colo={colo} loc={loc} | {mbps:.2f} Мбит/с")
            else:
                console.print(f"  [red][FAIL][/red] WARP SOCKS5 (127.0.0.1:{wport}) не отвечает.")
                any_failed = True
        _print_usque_log_hints()

    if "geo" in modules:
        ok_cnt = int(state.get("geo_last_ok_count") or 0)
        tot_cnt = int(state.get("geo_last_total_count") or 0)
        last_ts = float(state.get("geo_last_updated") or 0.0)
        last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m %H:%M") if last_ts > 0 else "никогда"
        cur_mode = "smart" if active_tunnel in COMBO_TUNNEL_MODES else str(state.get("geo_mode") or "smart")
        ai_tag = "да" if bool(state.get("geo_last_checked_ai", False)) else "нет"
        if not GEO_OUTBOUNDS_FILE.exists() or ok_cnt == 0:
            console.print("  [yellow][!][/yellow] Подписка: серверы ещё не отобраны.")
            if active_tunnel == "geo":
                any_failed = True
        else:
            console.print(
                f"  [dim]Подписка ({GEO_MODE_SHORT.get(cur_mode, cur_mode)}): сохранено {ok_cnt}/{tot_cnt} | "
                f"Проверка AI: {ai_tag} | Обновлено: {last_str}[/dim]"
            )
            if active_tunnel == "geo":
                if not is_geo_running(state):
                    console.print("  [yellow][STOP][/yellow] Подписка сейчас не запущена.")
                    any_failed = True
                else:
                    api_ok, alive, tested = get_geo_clash_alive_status(state)
                    if api_ok and tested > 0:
                        color = "green" if alive > 0 else "red"
                        console.print(
                            f"  [{color}][{'OK' if alive > 0 else 'FAIL'}][/{color}] Серверы Подписки: живых {alive} из {tested}")
                        if alive == 0:
                            any_failed = True
                    elif api_ok:
                        console.print("  [dim]Подписка: проверка живых серверов ещё не завершена.[/dim]")

    if any_failed:
        console.print("\n[yellow][!] Диагностика завершена: есть замечания выше.[/yellow]")
    else:
        console.print("\n[bold green][OK] Все активные проверки пройдены![/bold green]")

    pause_enter(console, "Нажмите Enter для возврата в меню «Диагностика, логи»...")


def run_diagnostics_wizard() -> str:
    """Manual menu for diagnostics and sanitized log collection (no auto-run on entry)."""
    while True:
        choice = select_menu(
            title="Диагностика, логи:",
            options=[
                ("run", "Запустить диагностику"),
                ("report", "Собрать диагностический отчет (логи)"),
                ("home", "Назад в главное меню"),
            ],
            default_index=0,
            console=console,
            subtitle="Проверка не запускается автоматически — выберите нужное действие.",
            allow_esc=True,
            esc_value="home",
            box_title="ДИАГНОСТИКА",
        )

        if choice == "home":
            return "home"
        if choice == "run":
            _run_readonly_diagnostics()
        elif choice == "report":
            handle_create_diagnostic_report()
            pause_enter(console, "Нажмите Enter для возврата...")
