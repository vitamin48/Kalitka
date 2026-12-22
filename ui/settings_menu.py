from __future__ import annotations

from bench.auto_picker import pick_best_strategy
from bench.blockcheck import run_blockcheck2_for_youtube
from bench.circular import test_circular_strategy
from config.settings import (
    APP_DIR,
    MAIN_LOG_FILE,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_STRATEGIES_FILE,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_combine_status,
    install_combine_autostart,
    is_autostart_installed,
    stop_all_combine_processes,
)
from core.security_check import add_defender_exclusion, get_security_status, open_smart_app_control_settings
from core.service import complete_uninstall
from core.shortcut import create_shortcuts, has_shortcuts, remove_shortcuts
from core.ui_widgets import confirm_menu, offer_open_tg_link, pause_enter, select_menu
from core.updater import discover_bundle_paths, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import configure_telegram_module, ensure_tg_proxy_running, get_tg_proxy_link
from ui.diagnostics import handle_create_diagnostic_report
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    prepare_module_binaries,
)
from ui.shared import (
    CHANNEL_HANDLE,
    console,
    open_channel,
    save_youtube_strategy_state,
    select_modules_menu,
)
from ui.warp_ui import handle_warp_settings_submenu
from ui.wizard import run_foreground_combine


def run_settings_menu() -> str:
    """Unified arrow-key Settings menu. Returns 'home' or 'exit'."""
    while True:
        state = load_state()
        modules = list(state.get("enabled_modules") or [])
        sec = get_security_status()
        running = get_combine_status()
        active_bins = [k for k, v in running.items() if v]

        sac_color = "red" if sec.sac_blocking else "green"
        mod_label = ", ".join(modules) if modules else "не выбраны"
        status_text = (
            f"Модули: [cyan]{mod_label}[/cyan] | "
            f"Работают: [green]{', '.join(active_bins) if active_bins else 'нет'}[/green]\n"
            f"Автозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'} | "
            f"Ярлыки: {'[green]Да[/green]' if has_shortcuts() else '[dim]Нет[/dim]'} | "
            f"Smart App Control: [{sac_color}]{sec.sac_label}[/{sac_color}]\n"
            f"Лог: [dim]{MAIN_LOG_FILE}[/dim]"
        )

        ch = select_menu(
            title="Управление модулями, стратегиями и службами:",
            options=[
                ("modules", "Изменить набор модулей (YouTube / Discord / Telegram / WARP)"),
                ("youtube", "Подобрать стратегию YouTube (каталог / blockcheck2 / circular)"),
                ("telegram", "Настроить и запустить Telegram (tg-ws-proxy-rs)"),
                ("warp", "Настройки Cloudflare WARP (Топ-3 SNI / geosite / domains_warp.txt)"),
                ("run", "Запустить все выбранные модули сейчас (в этом окне)"),
                ("autostart", "Установить / перезапустить автозапуск после перезагрузки"),
                ("stop", "Остановить все фоновые процессы Kalitka"),
                ("report", "Собрать обезличенный отчёт (.zip) для разработчика"),
                ("open_channel", f"Открыть Telegram-канал {CHANNEL_HANDLE}"),
                ("security", "Защита Windows (Smart App Control / исключения Защитника)"),
                ("shortcuts", "Ярлыки (Рабочий стол + меню «Пуск»)"),
                ("update", "Принудительно обновить все выбранные движки и .srs списки"),
                ("uninstall", "Полное удаление из системы (всё + WinDivert + ярлыки + файлы)"),
                ("home", "Назад в стартовое меню"),
                ("exit", "Выход"),
            ],
            default_index=0,
            console=console,
            subtitle=status_text,
            allow_esc=True,
            esc_value="home",
            box_title="НАСТРОЙКИ",
        )

        if ch == "modules":
            modules = select_modules_menu(modules)
            state["enabled_modules"] = modules
            save_state(state)
            prepare_module_binaries(modules, force=False)
            if "warp" in modules and WARP_CONFIG_FILE.exists():
                cfg_path = write_singbox_config(load_state(), modules)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(
                    f"[{'green' if ok else 'red'}]Правила sing-box (вкл. Telegram) обновлены: {msg}[/{'green' if ok else 'red'}]")

        elif ch == "youtube":
            bundle = prepare_module_binaries(["youtube"], force=False)
            if not bundle or not ensure_no_vpn_conflicts() or not ensure_no_competitors(allow_own_winws2=False,
                                                                                        interactive_kill=True) or not ensure_dns_ready():
                continue
            sub = select_menu(
                title="Выберите метод подбора YouTube:",
                options=[
                    ("catalog", "Каталог проверенных стратегий (12 шт., глубокий тест скорости)"),
                    ("blockcheck", "Официальный blockcheck2 (глубокий анализ канала, 2–6 мин)"),
                    ("circular", "Lua-оркестратор circular (5 стратегий, автопереключение на лету)"),
                    ("back", "Назад"),
                ],
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
                box_title="НАСТРОЙКИ",
            )
            if sub == "catalog":
                winner = pick_best_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console)
                if winner:
                    save_youtube_strategy_state(
                        state,
                        strategy_id=winner.strategy.get("id", "catalog"),
                        strategy_name=winner.strategy.get("name", "catalog"),
                        tcp_args=winner.strategy.get("tcp_args", []),
                        udp_args=winner.strategy.get("udp_args", []),
                        raw_args=[],
                        speed_mbps=winner.result.googlevideo_speed_mbps,
                    )
            elif sub == "blockcheck":
                tcp_args, res = run_blockcheck2_for_youtube(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                if tcp_args:
                    save_youtube_strategy_state(
                        state,
                        strategy_id="blockcheck2",
                        strategy_name=f"blockcheck2: {' '.join(tcp_args)}",
                        tcp_args=tcp_args,
                        udp_args=["--payload=quic_initial",
                                  "--lua-desync=fake:blob=fake_default_quic:repeats=6"],
                        raw_args=[],
                        speed_mbps=res.googlevideo_speed_mbps if res else 0.0,
                    )
            elif sub == "circular":
                raw_args, res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                save_youtube_strategy_state(
                    state,
                    strategy_id="circular",
                    strategy_name="Circular Orchestrator (5 стратегий)",
                    tcp_args=[],
                    udp_args=[],
                    raw_args=raw_args,
                    speed_mbps=res.googlevideo_speed_mbps,
                )

        elif ch == "telegram":
            prepare_module_binaries(["telegram"], force=False)
            ok, msg = configure_telegram_module(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                st = load_state()
                if "telegram" not in (st.get("enabled_modules") or []):
                    st["enabled_modules"] = list(st.get("enabled_modules") or []) + ["telegram"]
                    save_state(st)
                if "warp" in (st.get("enabled_modules") or []):
                    write_singbox_config(st, st["enabled_modules"])
                    console.print(
                        "[cyan]Связка активна: чаты через tg-ws-proxy, UDP-звонки Telegram автоматически через WARP.[/cyan]")
                run_ok, run_msg = ensure_tg_proxy_running(st)
                console.print(f"[{'green' if run_ok else 'red'}]{run_msg}[/{'green' if run_ok else 'red'}]")
                if run_ok:
                    link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
                    offer_open_tg_link(link, console, delay_sec=0.0)
                    if is_autostart_installed() and confirm_menu(
                            "Обновить задачу автозапуска с включённым модулем Telegram?", default=True,
                            console=console):
                        bundle = discover_bundle_paths()
                        a_ok, a_msg = install_combine_autostart(bundle, st["enabled_modules"])
                        console.print(f"[{'green' if a_ok else 'red'}]{a_msg}[/{'green' if a_ok else 'red'}]")

        elif ch == "warp":
            handle_warp_settings_submenu(modules)

        elif ch == "run":
            if not modules:
                console.print("[yellow]Модули не выбраны — сначала отметьте их в «Изменить набор модулей».[/yellow]")
                continue
            bundle = prepare_module_binaries(modules, force=False)
            run_foreground_combine(bundle, modules)

        elif ch == "autostart":
            if not modules:
                console.print("[yellow]Модули не выбраны — сначала отметьте их в «Изменить набор модулей».[/yellow]")
                continue
            bundle = prepare_module_binaries(modules, force=False)
            ok, msg = install_combine_autostart(bundle, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            if ok and "telegram" in modules:
                st = load_state()
                link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
                offer_open_tg_link(link, console, delay_sec=0.0)

        elif ch == "stop":
            stopped = stop_all_combine_processes()
            if stopped:
                for ln in stopped:
                    console.print(f"  [cyan]• {ln}[/cyan]")
            else:
                console.print("[dim]Фоновые процессы Kalitka не запущены.[/dim]")
            console.print("[green][OK] Готово.[/green]")

        elif ch == "report":
            handle_create_diagnostic_report()

        elif ch == "open_channel":
            open_channel(direct=False)

        elif ch == "security":
            sub = select_menu(
                title="Параметры защиты Windows:",
                options=[
                    ("sac", "Открыть настройки Smart App Control (Безопасность Windows)"),
                    ("excl", f"Добавить {APP_DIR} в исключения Защитника Windows"),
                    ("back", "Назад"),
                ],
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
                box_title="НАСТРОЙКИ",
            )
            if sub == "sac":
                open_smart_app_control_settings()
            elif sub == "excl":
                ok, msg = add_defender_exclusion(APP_DIR)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif ch == "shortcuts":
            sub = select_menu(
                title="Управление ярлыками запуска:",
                options=[
                    ("create", "Создать / обновить ярлыки (Рабочий стол + меню «Пуск»)"),
                    ("remove", "Удалить ярлыки"),
                    ("back", "Назад"),
                ],
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
                box_title="НАСТРОЙКИ",
            )
            if sub == "create":
                _, msgs = create_shortcuts()
                for m in msgs:
                    console.print(f"  [green]{m}[/green]")
            elif sub == "remove":
                removed = remove_shortcuts()
                for m in removed:
                    console.print(f"  [green]{m}[/green]")
                if not removed:
                    console.print("[dim]Ярлыки не найдены.[/dim]")

        elif ch == "update":
            stop_all_combine_processes()
            prepare_module_binaries(modules, force=True)
            if "warp" in modules:
                download_selected_rulesets(state.get("warp_geosites") or ["russia_inside"], force=True, console=console)

        elif ch == "uninstall":
            if confirm_menu("Точно полностью удалить Kalitka, автозапуск, WinDivert, ярлыки и все файлы?",
                            default=False, console=console):
                ok, lines = complete_uninstall()
                for ln in lines:
                    console.print(f"  • {ln}")
                console.print(
                    "[bold green]Полное удаление завершено.[/bold green]" if ok else "[yellow]Удаление завершилось с предупреждениями.[/yellow]")
                pause_enter(console, "Нажмите Enter, чтобы закрыть окно...")
                return "exit"

        elif ch == "home":
            return "home"

        elif ch == "exit":
            if confirm_menu("Вы действительно хотите закрыть Kalitka?", default=True, console=console):
                return "exit"
