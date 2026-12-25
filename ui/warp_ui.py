from __future__ import annotations

import subprocess

from config.settings import RUNTIME_DOMAINS_WARP, WARP_CONFIG_FILE, load_state, save_state
from core.orchestrator import (
    get_services_snapshot,
    is_autostart_installed,
    is_geo_updater_installed,
    is_warp_running,
    remove_geo_updater_task,
    restart_combine_in_background,
    restart_geo_only,
    restart_singbox_only,
    restart_warp_only,
    start_geo_only,
    start_telegram_only,
    start_warp_only,
    start_youtube_only,
    stop_geo_only,
    stop_telegram_only,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.ui_widgets import confirm_menu, offer_open_tg_link, pause_enter, select_menu
from core.updater import discover_bundle_paths, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import get_tg_proxy_link
from modules.warp import (
    check_warp_via_socks,
    ensure_warp_registered,
    pick_best_warp_profile,
    switch_warp_sni_from_top,
)
from ui.preflight import (
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    prepare_module_binaries,
)
from ui.shared import (
    ALL_SERVICE_IDS,
    SERVICE_DISPLAY_NAMES,
    console,
    format_service_status_markup,
    format_service_status_plain,
    get_active_modules,
    get_service_status,
    is_module_installed,
    select_modules_menu,
    select_warp_geosites_menu,
)
from ui.wizard import (
    setup_geo_module,
    setup_telegram_module,
    setup_warp_module,
    setup_youtube_module,
    verify_youtube_with_singbox,
)


def _offer_restart_warp_if_running(modules: list[str], prompt: str) -> None:
    u_alive, sb_alive, _ = is_warp_running()
    if u_alive or sb_alive or is_autostart_installed():
        if confirm_menu(prompt, default=True, console=console):
            if not ensure_no_active_foreign_tun():
                return
            ok, msg = restart_warp_only(modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def apply_warp_sni_change_to_running(modules: list[str]) -> None:
    _offer_restart_warp_if_running(modules, "Перезапустить WARP с новым SNI прямо сейчас?")


def _change_modules_set() -> None:
    state = load_state()
    prev_modules = get_active_modules(state)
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
        console.print(f"[{'green' if ok else 'red'}]Правила sing-box обновлены: {msg}[/{'green' if ok else 'red'}]")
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


def _start_service_action(module_id: str) -> None:
    state = load_state()
    modules = get_active_modules(state)
    status = get_service_status(module_id, state)

    if status == "not_installed":
        _reinstall_service_action(module_id, ask_confirm=False)
        return

    if module_id == "youtube":
        if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
            return
        bundle = prepare_module_binaries(["youtube"], force=False)
        ok, msg = start_youtube_only(bundle)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    if module_id == "telegram":
        prepare_module_binaries(["telegram"], force=False)
        ok, msg = start_telegram_only()
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            st = load_state()
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            console.print(f"  [dim]Ссылка для Telegram: {link}[/dim]")
        return

    if module_id == "warp":
        if not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["warp"], force=False)
        ok, msg = start_warp_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            wport = int(load_state().get("warp_socks_port") or 1080)
            wok, colo, loc, _ = check_warp_via_socks(wport, measure_speed=False)
            if wok:
                console.print(f"[bold green][OK] Связь через WARP подтверждена (узел {colo}, {loc})![/bold green]")
        return

    if module_id == "geo":
        if not WARP_CONFIG_FILE.exists():
            console.print("[yellow][i] Для Геоблока нужен WARP — запускаю установку WARP...[/yellow]")
            if not setup_warp_module(bundle=discover_bundle_paths(), is_reinstall=False, run_preflight=True):
                return
        if not is_warp_running()[0] and not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["warp", "geo"], force=False)
        ok, msg = start_geo_only(get_active_modules(load_state()))
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _stop_service_action(module_id: str) -> None:
    state = load_state()
    modules = get_active_modules(state)
    status = get_service_status(module_id, state)

    if status == "not_installed":
        console.print(f"[yellow]Сервис {SERVICE_DISPLAY_NAMES.get(module_id, module_id)} не установлен.[/yellow]")
        return

    if module_id == "youtube":
        for ln in stop_youtube_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
        console.print("[yellow][OK] YouTube остановлен.[/yellow]")
        return

    if module_id == "telegram":
        for ln in stop_telegram_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
        console.print("[yellow][OK] Telegram-прокси остановлен.[/yellow]")
        return

    if module_id == "warp":
        geo_present = is_module_installed("geo", state)
        if geo_present:
            if not confirm_menu(
                    "Остановка WARP физически выключит и Геоблок (общий kalitka-tun). Остановить оба?",
                    default=True,
                    console=console,
            ):
                return
        for ln in stop_warp_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
        extra = " и Геоблок" if geo_present else ""
        console.print(
            f"[yellow][OK] WARP{extra} остановлен (теперь можно безопасно включать сторонний VPN).[/yellow]"
        )
        return

    if module_id == "geo":
        ok, msg = stop_geo_only(modules)
        console.print(f"[{'yellow' if ok else 'red'}]{msg}[/{'yellow' if ok else 'red'}]")


def _restart_service_action(module_id: str) -> None:
    state = load_state()
    modules = get_active_modules(state)
    status = get_service_status(module_id, state)

    if status == "not_installed":
        console.print(f"[yellow]Сервис {SERVICE_DISPLAY_NAMES.get(module_id, module_id)} не установлен.[/yellow]")
        return

    if module_id == "youtube":
        stop_youtube_only()
        if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
            return
        bundle = prepare_module_binaries(["youtube"], force=False)
        ok, msg = start_youtube_only(bundle)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    if module_id == "telegram":
        stop_telegram_only()
        prepare_module_binaries(["telegram"], force=False)
        ok, msg = start_telegram_only()
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    if module_id == "warp":
        if not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["warp"], force=False)
        ok, msg = restart_warp_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            wport = int(load_state().get("warp_socks_port") or 1080)
            wok, colo, loc, _ = check_warp_via_socks(wport, measure_speed=False)
            if wok:
                console.print(f"[bold green][OK] Связь через WARP подтверждена (узел {colo}, {loc})![/bold green]")
        return

    if module_id == "geo":
        if not is_warp_running()[0] and not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["warp", "geo"], force=False)
        ok, msg = restart_geo_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _reinstall_service_action(module_id: str, ask_confirm: bool = True) -> None:
    name = SERVICE_DISPLAY_NAMES.get(module_id, module_id)
    if ask_confirm:
        notes = {
            "youtube": "Заново обновит компоненты и подберёт стратегию (domains_youtube.txt сохранится).",
            "telegram": "Создаст НОВЫЙ ключ прокси (старую ссылку в Telegram нужно будет заменить).",
            "warp": "Удалит warp_config.json, выполнит полную перерегистрацию и переподберёт SNI (domains_warp.txt сохранится).",
            "geo": "Заново запросит URL/ключи и прогонит 3-этапный отбор (domains_geo.txt сохранится).",
        }
        if not confirm_menu(
                f"Полностью переустановить {name}?",
                default=False,
                console=console,
                subtitle=notes.get(module_id, ""),
        ):
            return

    if module_id == "youtube":
        status, bundle = setup_youtube_module(bundle=None, is_reinstall=ask_confirm, run_preflight=True)
        if status == "ok":
            ok, msg = start_youtube_only(bundle)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            if ok:
                verify_youtube_with_singbox(bundle, get_active_modules(load_state()))
        return

    if module_id == "telegram":
        setup_telegram_module(
            regenerate_secret=ask_confirm,
            run_preflight=True,
            start_after=True,
            offer_link=True,
        )
        return

    if module_id == "warp":
        if setup_warp_module(bundle=None, is_reinstall=ask_confirm, run_preflight=True):
            if ensure_no_active_foreign_tun():
                fresh_mods = get_active_modules(load_state())
                ok, msg = start_warp_only(fresh_mods)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
                if ok:
                    verify_youtube_with_singbox(discover_bundle_paths(), fresh_mods)
        return

    if module_id == "geo":
        if setup_geo_module(run_preflight=True):
            if not is_warp_running()[0] and not ensure_no_active_foreign_tun():
                return
            ok, msg = restart_geo_only(get_active_modules(load_state()))
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _handle_service_card(module_id: str) -> None:
    """BIOS-style card for a single service with Вкл / Выкл / Перезапустить / Переустановить."""
    title_name = SERVICE_DISPLAY_NAMES.get(module_id, module_id)
    while True:
        state = load_state()
        status = get_service_status(module_id, state)
        status_markup = format_service_status_markup(status)

        subtitle_lines = [f"Статус: {status_markup}"]
        if module_id == "youtube" and status != "not_installed":
            subtitle_lines.append(f"Стратегия: [cyan]{state.get('selected_strategy_name') or '?'}[/cyan]")
        elif module_id == "telegram" and status != "not_installed":
            link = get_tg_proxy_link(int(state.get("tg_port") or 1443), str(state.get("tg_secret") or ""))
            subtitle_lines.append(f"Ссылка: [yellow]{link}[/yellow]")
        elif module_id == "warp":
            if status != "not_installed":
                subtitle_lines.append(f"SNI: [cyan]{state.get('warp_sni') or '?'}[/cyan]")
            if is_module_installed("geo", state):
                subtitle_lines.append(
                    "[yellow]Внимание: «Выкл» для WARP также остановит Геоблок (общий kalitka-tun).[/yellow]")
        elif module_id == "geo":
            if status != "not_installed":
                subtitle_lines.append(
                    f"Сохранено узлов: [cyan]{state.get('geo_last_ok_count') or 0}/{state.get('geo_last_total_count') or 0}[/cyan]"
                )
            subtitle_lines.append("«Выкл» отключает только маршруты Геоблока (WARP остаётся работать).")

        options: list[tuple[str, str]] = [
            ("start", "Вкл"),
            ("stop", "Выкл"),
            ("restart", "Перезапустить"),
            ("reinstall", "Переустановить"),
        ]
        if module_id == "telegram" and status != "not_installed":
            options.append(("tg_link", "Открыть / скопировать ссылку tg://proxy"))
        options.append(("back", "Назад"))

        action = select_menu(
            title=f"{title_name} — управление сервисом:",
            options=options,
            default_index=0 if status != "running" else 1,
            console=console,
            subtitle="\n".join(subtitle_lines),
            allow_esc=True,
            esc_value="back",
            box_title=title_name.upper(),
        )

        if action == "back":
            return
        if action == "start":
            _start_service_action(module_id)
        elif action == "stop":
            _stop_service_action(module_id)
        elif action == "restart":
            _restart_service_action(module_id)
        elif action == "reinstall":
            _reinstall_service_action(module_id, ask_confirm=(status != "not_installed"))
        elif action == "tg_link":
            st = load_state()
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            offer_open_tg_link(link, console, delay_sec=0.0)


def handle_services_control_menu() -> None:
    """List ALL 4 services with status badges + Restart All + Change Modules Set."""
    while True:
        state = load_state()
        active_modules = get_active_modules(state)
        snap = get_services_snapshot(active_modules, state=state)

        opts: list[tuple[str, str]] = []
        status_parts: list[str] = []
        for mid in ALL_SERVICE_IDS:
            display = SERVICE_DISPLAY_NAMES.get(mid, mid)
            st_key = get_service_status(mid, state, snap)
            opts.append((mid, f"{display:<10} {format_service_status_plain(st_key)}"))
            status_parts.append(f"{display}: {format_service_status_markup(st_key)}")

        opts.extend([
            ("restart_all", "Перезапустить все сервисы"),
            ("modules", "Изменить набор модулей"),
            ("back", "Назад в главное меню"),
        ])

        picked = select_menu(
            title="Управление сервисами:",
            options=opts,
            default_index=0,
            console=console,
            subtitle=" | ".join(status_parts),
            allow_esc=True,
            esc_value="back",
            box_title="СЕРВИСЫ",
        )

        if picked == "back":
            return

        if picked in ALL_SERVICE_IDS:
            _handle_service_card(picked)
            continue

        if picked == "restart_all":
            if not active_modules:
                console.print("[yellow]Нет установленных сервисов для перезапуска.[/yellow]")
                continue
            if "warp" in active_modules and not ensure_no_active_foreign_tun():
                continue
            if not ensure_no_competitors(allow_own_winws2=True, interactive_kill=True):
                continue
            bundle = prepare_module_binaries(active_modules, force=False)
            ok, msg = restart_combine_in_background(bundle, active_modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            continue

        if picked == "modules":
            _change_modules_set()


def handle_warp_control_menu() -> None:
    """Explicit Start / Stop / Restart menu for WARP only (leaves winws2 & tg-ws-proxy untouched)."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        u_alive, sb_alive, tun_up = is_warp_running()
        cur_sni = str(state.get("warp_sni") or "?")

        if u_alive and sb_alive and tun_up:
            status_line = f"[green]РАБОТАЕТ[/green] (SNI: {cur_sni}, kalitka-tun Up)"
        elif u_alive or sb_alive or tun_up:
            status_line = f"[yellow]ЧАСТИЧНО / СБОЙ[/yellow] (usque={u_alive}, sing-box={sb_alive}, tun={tun_up})"
        else:
            status_line = "[dim]ОСТАНОВЛЕН[/dim]"

        sub = select_menu(
            title="Управление WARP (usque + sing-box TUN):",
            options=[
                ("start", "Запустить WARP"),
                ("stop", "Остановить WARP (освободить TUN перед Happ/VPN)"),
                ("restart", "Перезапустить WARP (восстановить после стороннего VPN)"),
                ("back", "Назад"),
            ],
            default_index=0 if not (u_alive and sb_alive and tun_up) else 2,
            console=console,
            subtitle=(
                f"Состояние WARP: {status_line}\n"
                "Затрагивает только WARP/sing-box (YouTube и Telegram продолжают работать).\n"
                "Остановка действует в текущей сессии и не удаляет автозапуск."
            ),
            allow_esc=True,
            esc_value="back",
            box_title="НАСТРОЙКИ",
        )

        if sub == "back":
            return

        if sub == "stop":
            for ln in stop_warp_only():
                console.print(f"  [cyan]• {ln}[/cyan]")
            console.print(
                "[green][OK] WARP остановлен (YouTube и Telegram не затронуты). Теперь можно безопасно включать сторонний VPN.[/green]")
            continue

        if sub in ("start", "restart"):
            if not ensure_no_active_foreign_tun():
                continue
            prepare_module_binaries(["warp"], force=False)
            ok, msg = restart_warp_only(modules) if sub == "restart" else start_warp_only(modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            if ok:
                wport = int(load_state().get("warp_socks_port") or 1080)
                wok, colo, loc, _ = check_warp_via_socks(wport, measure_speed=False)
                if wok:
                    console.print(f"[bold green][OK] Связь через WARP подтверждена (узел {colo}, {loc})![/bold green]")
                else:
                    console.print(
                        "[yellow][!] Локальный туннель поднят, но тест trace не ответил — при необходимости смените SNI в «Настройки → Другое».[/yellow]")


def handle_warp_settings_submenu(modules: list[str] | None = None) -> None:
    while True:
        state = load_state()
        cur_mods = get_active_modules(state)
        top3 = list(state.get("warp_top_snis") or [])
        top_str = ", ".join(f"{x.get('sni')} ({x.get('speed_mbps')} Мбит/с)" for x in top3) if top3 else "не сохранён"
        sub = select_menu(
            title="Тонкие настройки Cloudflare WARP:",
            options=[
                ("switch_sni", "Быстро переключить SNI из сохранённых (топ-3)"),
                ("tune", "Подобрать SNI заново (без удаления warp_config.json)"),
                ("geosite", "Изменить расширенные geosite-списки (чекбоксы)"),
                ("edit_domains", f"Открыть {RUNTIME_DOMAINS_WARP.name} в Блокноте и пересобрать sing-box"),
                ("back", "Назад"),
            ],
            default_index=0,
            console=console,
            subtitle=(
                f"Текущий SNI: {state.get('warp_sni')} | Топ-3: {top_str}\n"
                f"Geosite: {', '.join(state.get('warp_geosites') or ['russia_inside'])}"
            ),
            allow_esc=True,
            esc_value="back",
            box_title="WARP",
        )
        if sub == "back":
            return
        if sub == "switch_sni":
            ok, msg = switch_warp_sni_from_top(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                apply_warp_sni_change_to_running(cur_mods)
        elif sub == "tune":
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
                cfg_path = write_singbox_config(st, cur_mods)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                apply_warp_sni_change_to_running(cur_mods)
        elif sub == "geosite":
            geosites = select_warp_geosites_menu(state.get("warp_geosites") or ["russia_inside"], cur_mods)
            state["warp_geosites"] = geosites
            save_state(state)
            download_selected_rulesets(geosites, console=console)
            cfg_path = write_singbox_config(state, cur_mods)
            ok, msg = validate_singbox_config(cfg_path)
            console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
            if ok:
                _offer_restart_warp_if_running(cur_mods, "Перезапустить WARP, чтобы применить новые geosite-правила?")
        elif sub == "edit_domains":
            try:
                subprocess.Popen(["notepad.exe", str(RUNTIME_DOMAINS_WARP)])
                pause_enter(console,
                            "Отредактируйте файл в Блокноте, сохраните и нажмите Enter для пересборки sing-box...")
                fresh_state = load_state()
                fresh_mods = get_active_modules(fresh_state)
                cfg_path = write_singbox_config(fresh_state, fresh_mods)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(
                    f"[{'green' if ok else 'red'}]Конфиг sing-box обновлён: {msg}[/{'green' if ok else 'red'}]")
                if ok:
                    _offer_restart_warp_if_running(fresh_mods,
                                                   "Перезапустить WARP, чтобы применить обновлённый список доменов?")
            except Exception as exc:
                console.print(f"[red]Не удалось открыть Блокнот: {exc}[/red]")
