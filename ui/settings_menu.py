from __future__ import annotations

from datetime import datetime
from pathlib import Path

from bench.blockcheck import run_blockcheck2_for_youtube
from bench.circular import test_circular_strategy
from config.settings import (
    APP_DIR,
    COMBO_TUNNEL_MODES,
    MAIN_LOG_FILE,
    RUNTIME_DOMAINS_GEO,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_active_tunnel,
    install_combine_autostart,
    install_geo_updater_task,
    is_autostart_installed,
    is_combo_running,
    is_geo_running,
    is_geo_updater_installed,
    is_warp_fully_up,
    is_youtube_running,
    remove_combine_autostart,
    remove_geo_updater_task,
    restart_combo_only,
    restart_warp_only,
    start_youtube_only,
    stop_all_combine_processes,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS, edit_text_file
from core.security_check import add_defender_exclusion, get_security_status, open_smart_app_control_settings
from core.service import complete_uninstall
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import (
    BundlePaths,
    discover_bundle_paths,
    download_geo_rulesets,
    download_ru_rulesets,
    download_selected_rulesets,
)
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.warp import ensure_warp_registered, pick_best_warp_profile, switch_warp_sni_from_top
from ui.geo_ui import offer_reload_singbox, print_saved_geo_nodes, run_geo_setup_flow, switch_geo_mode_flow
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    prepare_module_binaries,
)
from ui.shared import (
    GEO_MODE_SHORT,
    TUNNEL_MODE_SHORT,
    console,
    get_active_modules,
    save_youtube_strategy_state,
    select_warp_geosites_menu,
    switch_youtube_strategy_from_top,
)
from ui.warp_ui import apply_warp_sni_change_to_running, switch_tunnel_mode_flow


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

    dpi_name = "nfqws2" if IS_LINUX else "winws2.exe"
    if is_youtube_running() or is_autostart_installed():
        if confirm_menu(f"Перезапустить YouTube ({dpi_name}) с новой стратегией прямо сейчас?", default=True,
                        console=console):
            stop_youtube_only()
            ok, msg = start_youtube_only(bundle)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _edit_domain_file(file_path: Path, service_kind: str) -> None:
    if not edit_text_file(file_path, console):
        return

    fresh_state = load_state()
    fresh_mods = get_active_modules(fresh_state)
    dpi_name = "nfqws2" if IS_LINUX else "winws2.exe"

    if service_kind == "youtube":
        if is_youtube_running() and confirm_menu(
                f"Перезапустить YouTube ({dpi_name}), чтобы применить обновлённый список доменов?",
                default=True,
                console=console,
        ):
            stop_youtube_only()
            ok, msg = start_youtube_only(discover_bundle_paths())
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    tunnel = get_active_tunnel(fresh_state)
    if service_kind == "warp":
        if tunnel not in ("warp", "geo", *COMBO_TUNNEL_MODES):
            console.print(
                "[dim]Список сохранён (будет учтён после настройки WARP, связки или Подписки в режиме Б).[/dim]")
            return
        cfg_path = write_singbox_config(fresh_state, fresh_mods, tunnel_mode=tunnel)
        ok, msg = validate_singbox_config(cfg_path)
        console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
        if ok:
            offer_reload_singbox(fresh_mods, tunnel_mode=tunnel)
        return

    if service_kind == "geo":
        if tunnel not in ("geo", *COMBO_TUNNEL_MODES):
            console.print("[dim]Список сохранён (будет учтён при работе Подписки в режимах Б/В или в связке).[/dim]")
            return
        cfg_path = write_singbox_config(fresh_state, fresh_mods, tunnel_mode=tunnel)
        ok, msg = validate_singbox_config(cfg_path)
        console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
        if ok and is_geo_running(fresh_state):
            offer_reload_singbox(fresh_mods, tunnel_mode=tunnel)


def _run_manual_settings_menu() -> None:
    """Manual editing of user domain lists only."""
    while True:
        choice = select_menu(
            title="Ручная настройка (списки доменов):",
            options=[
                ("yt", f"YouTube — открыть {RUNTIME_DOMAINS_YOUTUBE.name}"),
                ("warp", f"Заблокированные сайты (WARP / Связка / Подписка Б) — открыть {RUNTIME_DOMAINS_WARP.name}"),
                ("geo", f"Сайты с геоблоком (Связка / Подписка Б и В) — открыть {RUNTIME_DOMAINS_GEO.name}"),
                ("back", "Назад в Настройки"),
            ],
            default_index=0,
            console=console,
            subtitle="Пользовательские правки сохраняются при обновлениях Kalitka.",
            allow_esc=True,
            esc_value="back",
            box_title="РУЧНАЯ НАСТРОЙКА",
        )
        if choice == "back":
            return
        if choice == "yt":
            _edit_domain_file(RUNTIME_DOMAINS_YOUTUBE, "youtube")
        elif choice == "warp":
            _edit_domain_file(RUNTIME_DOMAINS_WARP, "warp")
        elif choice == "geo":
            _edit_domain_file(RUNTIME_DOMAINS_GEO, "geo")


def _run_autostart_menu() -> None:
    """Toggle autostart: install/update or remove Task Scheduler / systemd entry."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        installed = is_autostart_installed()
        choice = select_menu(
            title="Автозапуск Kalitka:",
            options=[
                ("install", "Обновить службу автозапуска" if installed else "Установить и включить автозапуск"),
                *([("remove", "Выключить (удалить автозапуск)")] if installed else []),
                ("back", "Назад в Настройки"),
            ],
            default_index=0,
            console=console,
            subtitle=(
                f"Статус: {'[green]ВКЛЮЧЁН[/green]' if installed else '[dim]ВЫКЛЮЧЕН[/dim]'}\n"
                "Запускает активные сервисы в фоне после старта системы."
            ),
            allow_esc=True,
            esc_value="back",
            box_title="АВТОЗАПУСК",
        )
        if choice == "back":
            return
        if choice == "install":
            if not modules:
                console.print(
                    "[yellow]Нет установленных модулей — сначала установите их в «Управление сервисами».[/yellow]")
                continue
            bundle = prepare_module_binaries(modules, force=False)
            ok, msg = install_combine_autostart(bundle, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        elif choice == "remove":
            if confirm_menu("Удалить автозапуск Kalitka после перезагрузки ПК?", default=False, console=console):
                console.print(f"[yellow]{remove_combine_autostart()}[/yellow]")


def _run_other_settings_menu() -> None:
    """Temporary home for fine-grained options moved out of the main Settings menu."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        sec = get_security_status()
        sac_color = "red" if sec.sac_blocking else "green"
        task_on = is_geo_updater_installed()
        ok_cnt = int(state.get("geo_last_ok_count") or 0)
        tot_cnt = int(state.get("geo_last_total_count") or 0)
        last_ts = float(state.get("geo_last_updated") or 0.0)
        last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m %H:%M") if last_ts > 0 else "никогда"

        options: list[tuple[str, str]] = []
        if state.get("youtube_top_strategies"):
            options.append(("yt_top3", "YouTube: быстро переключить стратегию из топ-3"))
        options.extend([
            ("yt_blockcheck", "YouTube: официальный blockcheck2 (глубокий анализ, 2–6 мин)"),
            ("yt_circular", "YouTube: Lua-оркестратор circular (5 стратегий)"),
        ])
        if state.get("warp_top_snis"):
            options.append(("warp_sni_top3", "WARP: быстро переключить SNI из топ-3"))
        options.extend([
            ("warp_sni_repick", "WARP: переподбрать SNI (без удаления warp_config.json)"),
            ("warp_geosite", "Списки заблокированных сайтов (WARP / Связка / Подписка Б)"),
            ("geo_refresh", "Подписка: обновить список серверов (без смены URL)"),
            ("geo_top", f"Подписка: показать текущий топ-{ok_cnt} серверов"),
            ("geo_task", f"Подписка: автообновление каждый час — {'Выключить' if task_on else 'Включить'}"),
            ("dns_fix", "Система: проверить / исправить DNS (DoH/DoT или сброс адаптера)"),
        ])
        if IS_WINDOWS:
            options.extend([
                ("sac", "Система: открыть настройки Smart App Control (Безопасность Windows)"),
                ("excl", f"Система: добавить {APP_DIR} в исключения Защитника Windows"),
            ])
        options.append(("back", "Назад в Настройки"))

        env_label = f"Smart App Control: [{sac_color}]{sec.sac_label}[/{sac_color}]" if IS_WINDOWS else f"Среда: [cyan]{sec.sac_label}[/cyan]"
        ch = select_menu(
            title="Другое (тонкие и дополнительные функции):",
            options=options,
            default_index=0,
            console=console,
            subtitle=f"{env_label} | Подписка: {ok_cnt}/{tot_cnt} ({last_str})",
            allow_esc=True,
            esc_value="back",
            box_title="ДРУГОЕ",
        )

        if ch == "back":
            return

        if ch == "yt_top3":
            ok, msg = switch_youtube_strategy_from_top()
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                _after_youtube_strategy_saved(discover_bundle_paths())

        elif ch == "yt_blockcheck":
            bundle = prepare_module_binaries(["youtube"], force=False)
            if not bundle or not ensure_no_vpn_conflicts() or not ensure_no_competitors(allow_own_winws2=False,
                                                                                        interactive_kill=True) or not ensure_dns_ready():
                continue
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

        elif ch == "yt_circular":
            bundle = prepare_module_binaries(["youtube"], force=False)
            if not bundle or not ensure_no_vpn_conflicts() or not ensure_no_competitors(allow_own_winws2=False,
                                                                                        interactive_kill=True) or not ensure_dns_ready():
                continue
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

        elif ch == "warp_sni_top3":
            ok, msg = switch_warp_sni_from_top(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                apply_warp_sni_change_to_running(modules)

        elif ch == "warp_sni_repick":
            stop_warp_only()
            bundle = prepare_module_binaries(["warp"], force=False)
            if not ensure_no_vpn_conflicts():
                continue
            if ensure_warp_registered(bundle, console):
                pick_best_warp_profile(console)
                st = load_state()
                cur_mods = get_active_modules(st)
                if "warp" not in cur_mods:
                    cur_mods.append("warp")
                    st["enabled_modules"] = cur_mods
                    save_state(st)
                download_selected_rulesets(st.get("warp_geosites") or ["russia_inside"], console=console)
                tunnel = get_active_tunnel(st)
                target = tunnel if tunnel in COMBO_TUNNEL_MODES else "warp"
                cfg_path = write_singbox_config(st, cur_mods, tunnel_mode=target)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                apply_warp_sni_change_to_running(cur_mods)

        elif ch == "warp_geosite":
            geosites = select_warp_geosites_menu(state.get("warp_geosites") or ["russia_inside"], modules)
            state["warp_geosites"] = geosites
            save_state(state)
            download_selected_rulesets(geosites, console=console)
            tunnel = get_active_tunnel(state)
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
                cfg_path = write_singbox_config(state, modules, tunnel_mode=tunnel)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                if ok and tunnel in COMBO_TUNNEL_MODES and is_combo_running(state):
                    if confirm_menu("Перезапустить связку, чтобы применить новые списки?", default=True,
                                    console=console):
                        if ensure_no_active_foreign_tun():
                            r_ok, r_msg = restart_combo_only(tunnel, modules)
                            console.print(f"[{'green' if r_ok else 'red'}]{r_msg}[/{'green' if r_ok else 'red'}]")
                elif ok and tunnel == "warp" and is_warp_fully_up():
                    if confirm_menu("Перезапустить WARP, чтобы применить новые списки?", default=True, console=console):
                        if ensure_no_active_foreign_tun():
                            r_ok, r_msg = restart_warp_only(modules)
                            console.print(f"[{'green' if r_ok else 'red'}]{r_msg}[/{'green' if r_ok else 'red'}]")
                elif ok and tunnel == "geo" and is_geo_running(state):
                    offer_reload_singbox(modules, tunnel_mode="geo")

        elif ch == "geo_refresh":
            if run_geo_setup_flow(modules, ask_sources=False, ask_mode=False):
                tunnel = get_active_tunnel(load_state())
                offer_reload_singbox(
                    get_active_modules(load_state()),
                    tunnel_mode=tunnel if tunnel in COMBO_TUNNEL_MODES else "geo",
                )

        elif ch == "geo_top":
            print_saved_geo_nodes()
            pause_enter(console, "Нажмите Enter для возврата...")

        elif ch == "geo_task":
            if task_on:
                console.print(f"[yellow]{remove_geo_updater_task()}[/yellow]")
            else:
                ok, msg = install_geo_updater_task()
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif ch == "dns_fix":
            ensure_dns_ready()
            pause_enter(console, "Нажмите Enter для возврата...")

        elif ch == "sac":
            open_smart_app_control_settings()

        elif ch == "excl":
            ok, msg = add_defender_exclusion(APP_DIR)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def run_settings_menu() -> str:
    """Simplified Settings menu."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        autostart_on = is_autostart_installed()
        cur_tunnel = get_active_tunnel(state)
        cur_geo_mode = str(state.get("geo_mode") or "smart")
        geo_mode_label = (
            "Б: Умная маршрутизация (связка)"
            if cur_tunnel in COMBO_TUNNEL_MODES
            else GEO_MODE_SHORT.get(cur_geo_mode, cur_geo_mode)
        )
        status_text = (
            f"Автозапуск: {'[green]Вкл[/green]' if autostart_on else '[dim]Выкл[/dim]'} | "
            f"Туннель: [cyan]{TUNNEL_MODE_SHORT.get(cur_tunnel, 'не задан')}[/cyan] | "
            f"Лог: [dim]{MAIN_LOG_FILE}[/dim]"
        )

        ch = select_menu(
            title="Настройки:",
            options=[
                ("autostart", f"Автозапуск ({'Вкл — обновить / выключить' if autostart_on else 'Выкл — установить'})"),
                ("tunnel_mode", f"Режим туннеля / Связка (сейчас: {TUNNEL_MODE_SHORT.get(cur_tunnel, 'не задан')})"),
                ("geo_mode", f"Режим Подписки (сейчас: {geo_mode_label})"),
                ("update", "Обновление компонентов"),
                ("manual", "Ручная настройка"),
                ("other", "Другое"),
                ("uninstall", "Полное удаление Kalitka"),
                ("home", "Назад в главное меню"),
                ("exit", "Выход"),
            ],
            default_index=0,
            console=console,
            subtitle=status_text,
            allow_esc=True,
            esc_value="home",
            box_title="НАСТРОЙКИ",
        )

        if ch == "autostart":
            _run_autostart_menu()

        elif ch == "tunnel_mode":
            switch_tunnel_mode_flow()

        elif ch == "geo_mode":
            switch_geo_mode_flow()

        elif ch == "update":
            if not modules:
                console.print("[yellow]Нет установленных модулей для обновления.[/yellow]")
                continue
            stop_all_combine_processes()
            prepare_module_binaries(modules, force=True)
            if "warp" in modules:
                download_selected_rulesets(state.get("warp_geosites") or ["russia_inside"], force=True,
                                           console=console)
            if "geo" in modules:
                gm = "smart" if cur_tunnel in COMBO_TUNNEL_MODES else str(load_state().get("geo_mode") or "smart")
                if gm in ("smart", "geo_only"):
                    download_geo_rulesets(force=True, console=console)
                if gm == "smart":
                    download_ru_rulesets(force=True, console=console)
            console.print("[green][OK] Обновление компонентов завершено.[/green]")

        elif ch == "manual":
            _run_manual_settings_menu()

        elif ch == "other":
            _run_other_settings_menu()

        elif ch == "uninstall":
            extra_target = "WinDivert" if IS_WINDOWS else "nftables/systemd"
            if confirm_menu(f"Точно полностью удалить Kalitka, автозапуск, {extra_target}, ярлыки и все файлы?",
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
