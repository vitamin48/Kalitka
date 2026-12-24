from __future__ import annotations

from bench.auto_picker import pick_top_strategies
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
    install_combine_autostart,
    is_autostart_installed,
    is_geo_updater_installed,
    is_warp_running,
    is_youtube_running,
    remove_geo_updater_task,
    restart_singbox_only,
    start_youtube_only,
    stop_all_combine_processes,
    stop_telegram_only,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.security_check import add_defender_exclusion, get_security_status, open_smart_app_control_settings
from core.service import complete_uninstall
from core.shortcut import create_shortcuts, has_shortcuts, remove_shortcuts
from core.ui_widgets import confirm_menu, offer_open_tg_link, pause_enter, select_menu
from core.updater import BundlePaths, discover_bundle_paths, download_geo_rulesets, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import configure_telegram_module, ensure_tg_proxy_running, get_tg_proxy_link
from ui.geo_ui import handle_geo_settings_submenu
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    prepare_module_binaries,
)
from ui.shared import (
    CHANNEL_HANDLE,
    console,
    get_active_modules,
    open_channel,
    save_youtube_strategy_state,
    select_modules_menu,
    serialize_youtube_strategy_entry,
    switch_youtube_strategy_from_top,
)
from ui.warp_ui import handle_warp_settings_submenu


def _after_youtube_strategy_saved(bundle: BundlePaths | None) -> None:
    st = load_state()
    cur_mods = get_active_modules(st)
    if "youtube" not in cur_mods:
        cur_mods.append("youtube")
        st["enabled_modules"] = cur_mods
        save_state(st)
        console.print("[cyan]Модуль YouTube добавлен в список активных модулей.[/cyan]")

    if is_autostart_installed():
        if update_autostart_scripts_if_installed(bundle, cur_mods):
            console.print("[cyan]Скрипты автозапуска обновлены с новой стратегией YouTube.[/cyan]")

    if is_youtube_running() or is_autostart_installed():
        if confirm_menu("Перезапустить YouTube (winws2.exe) с новой стратегией прямо сейчас?", default=True,
                        console=console):
            stop_youtube_only()
            ok, msg = start_youtube_only(bundle)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def run_settings_menu() -> str:
    """Clean Settings menu without duplicates from Main Menu / Diagnostics."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        sec = get_security_status()

        sac_color = "red" if sec.sac_blocking else "green"
        mod_label = ", ".join(modules) if modules else "не выбраны"
        status_text = (
            f"Модули: [cyan]{mod_label}[/cyan] | "
            f"Автозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'} | "
            f"Ярлыки: {'[green]Да[/green]' if has_shortcuts() else '[dim]Нет[/dim]'}\n"
            f"Smart App Control: [{sac_color}]{sec.sac_label}[/{sac_color}] | Лог: [dim]{MAIN_LOG_FILE}[/dim]"
        )

        ch = select_menu(
            title="Дополнительные настройки (для продвинутых):",
            options=[
                ("modules", "Изменить набор модулей (YouTube / Telegram / WARP / Геоблок)"),
                ("youtube", "Подобрать стратегию YouTube (каталог / топ-3 / blockcheck2 / circular)"),
                ("telegram", "Настроить Telegram-прокси (tg-ws-proxy-rs)"),
                ("warp", "Настройки Cloudflare WARP (Топ-3 SNI / geosite / domains_warp.txt)"),
                ("geo", "Настройки Геоблока / Подписки (URL/ключи, фильтр, domains_geo.txt, автообновление)"),
                ("autostart", "Установить / обновить автозапуск после перезагрузки"),
                ("shortcuts", "Ярлыки (Рабочий стол + меню «Пуск»)"),
                ("security", "Защита Windows и принудительное обновление движков"),
                ("open_channel", f"Открыть Telegram-канал {CHANNEL_HANDLE}"),
                ("uninstall", "Полное удаление из системы (всё + WinDivert + ярлыки + файлы)"),
                ("home", "Назад в Главное меню"),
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
            prev_modules = list(modules)
            modules = select_modules_menu(prev_modules)
            removed = [m for m in prev_modules if m not in modules]

            if "youtube" in removed:
                for ln in stop_youtube_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
            if "telegram" in removed:
                for ln in stop_telegram_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
            if "warp" in removed:
                for ln in stop_warp_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
            if "geo" in removed and is_geo_updater_installed():
                console.print(f"  [yellow]{remove_geo_updater_task()}[/yellow]")

            state["enabled_modules"] = modules
            save_state(state)
            bundle = prepare_module_binaries(modules, force=False)
            if "warp" in modules and WARP_CONFIG_FILE.exists():
                cfg_path = write_singbox_config(load_state(), modules)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(
                    f"[{'green' if ok else 'red'}]Правила sing-box обновлены: {msg}[/{'green' if ok else 'red'}]")
                if "geo" in removed and ok:
                    _, sb_alive, _ = is_warp_running()
                    if sb_alive and confirm_menu(
                            "Перезапустить sing-box.exe, чтобы отключить маршруты Геоблока?",
                            default=True,
                            console=console,
                    ):
                        r_ok, r_msg = restart_singbox_only(modules)
                        console.print(f"[{'green' if r_ok else 'red'}]{r_msg}[/{'green' if r_ok else 'red'}]")
            if update_autostart_scripts_if_installed(bundle, modules):
                console.print("[cyan]Скрипты автозапуска обновлены под новый набор модулей.[/cyan]")

        elif ch == "youtube":
            st_yt = load_state()
            yt_opts: list[tuple[str, str]] = [
                ("catalog", "Каталог проверенных стратегий (12 шт., сохраняет топ-3)"),
            ]
            if st_yt.get("youtube_top_strategies"):
                yt_opts.append(("switch_top", "Быстро переключить стратегию из сохранённых (топ-3)"))
            yt_opts.extend([
                ("blockcheck", "Официальный blockcheck2 (глубокий анализ канала, 2–6 мин)"),
                ("circular", "Lua-оркестратор circular (5 стратегий, автопереключение на лету)"),
                ("back", "Назад"),
            ])
            sub = select_menu(
                title="Выберите метод подбора / переключения YouTube:",
                options=yt_opts,
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
                box_title="НАСТРОЙКИ",
            )
            if sub == "back":
                continue
            if sub == "switch_top":
                ok, msg = switch_youtube_strategy_from_top()
                console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
                if ok:
                    _after_youtube_strategy_saved(discover_bundle_paths())
                continue

            bundle = prepare_module_binaries(["youtube"], force=False)
            if not bundle or not ensure_no_vpn_conflicts() or not ensure_no_competitors(allow_own_winws2=False,
                                                                                        interactive_kill=True) or not ensure_dns_ready():
                continue
            if sub == "catalog":
                top_benchmarks = pick_top_strategies(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console,
                                                     top_n=3)
                if top_benchmarks:
                    winner = top_benchmarks[0]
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
                        load_state(),
                        strategy_id=winner.strategy.get("id", "catalog"),
                        strategy_name=winner.strategy.get("name", "catalog"),
                        tcp_args=winner.strategy.get("tcp_args", []),
                        udp_args=winner.strategy.get("udp_args", []),
                        raw_args=[],
                        speed_mbps=winner.result.googlevideo_speed_mbps,
                        mode="catalog",
                        top_strategies=top_entries,
                    )
                    _after_youtube_strategy_saved(bundle)
            elif sub == "blockcheck":
                tcp_args, res = run_blockcheck2_for_youtube(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                if tcp_args:
                    save_youtube_strategy_state(
                        load_state(),
                        strategy_id="blockcheck2",
                        strategy_name=f"blockcheck2: {' '.join(tcp_args)}",
                        tcp_args=tcp_args,
                        udp_args=["--payload=quic_initial",
                                  "--lua-desync=fake:blob=fake_default_quic:repeats=6"],
                        raw_args=[],
                        speed_mbps=res.googlevideo_speed_mbps if res else 0.0,
                        mode="blockcheck2",
                    )
                    _after_youtube_strategy_saved(bundle)
            elif sub == "circular":
                raw_args, res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                should_save = res.success
                if not should_save:
                    should_save = confirm_menu(
                        "Тест circular не прошёл. Всё равно сохранить его и перезаписать текущую стратегию?",
                        default=False,
                        console=console,
                    )
                if should_save:
                    save_youtube_strategy_state(
                        load_state(),
                        strategy_id="circular",
                        strategy_name="Circular Orchestrator (5 стратегий)",
                        tcp_args=[],
                        udp_args=[],
                        raw_args=raw_args,
                        speed_mbps=res.googlevideo_speed_mbps,
                        mode="circular",
                    )
                    _after_youtube_strategy_saved(bundle)
                else:
                    console.print("[dim]Предыдущая стратегия YouTube сохранена без изменений.[/dim]")

        elif ch == "telegram":
            prepare_module_binaries(["telegram"], force=False)
            ok, msg = configure_telegram_module(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                st = load_state()
                cur_mods = get_active_modules(st)
                if "telegram" not in cur_mods:
                    cur_mods.append("telegram")
                    st["enabled_modules"] = cur_mods
                    save_state(st)
                if "warp" in cur_mods:
                    write_singbox_config(st, cur_mods)
                    console.print(
                        "[cyan]Связка активна: чаты через tg-ws-proxy, прямой трафик и UDP-звонки Telegram через WARP.[/cyan]")
                run_ok, run_msg = ensure_tg_proxy_running(st)
                console.print(f"[{'green' if run_ok else 'red'}]{run_msg}[/{'green' if run_ok else 'red'}]")
                if run_ok:
                    link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
                    offer_open_tg_link(link, console, delay_sec=0.0)
                    if is_autostart_installed() and confirm_menu(
                            "Обновить задачу автозапуска с включённым модулем Telegram?", default=True,
                            console=console):
                        bundle = discover_bundle_paths()
                        a_ok, a_msg = install_combine_autostart(bundle, cur_mods)
                        console.print(f"[{'green' if a_ok else 'red'}]{a_msg}[/{'green' if a_ok else 'red'}]")

        elif ch == "warp":
            handle_warp_settings_submenu()

        elif ch == "geo":
            handle_geo_settings_submenu()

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

        elif ch == "security":
            sub = select_menu(
                title="Защита Windows и обновления:",
                options=[
                    ("update", "Принудительно обновить все выбранные движки и .srs списки"),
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
            if sub == "update":
                stop_all_combine_processes()
                prepare_module_binaries(modules, force=True)
                if "warp" in modules:
                    download_selected_rulesets(state.get("warp_geosites") or ["russia_inside"], force=True,
                                               console=console)
                if "geo" in modules:
                    download_geo_rulesets(force=True, console=console)
            elif sub == "sac":
                open_smart_app_control_settings()
            elif sub == "excl":
                ok, msg = add_defender_exclusion(APP_DIR)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif ch == "open_channel":
            open_channel(direct=False)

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
