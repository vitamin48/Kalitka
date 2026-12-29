from __future__ import annotations

from config.settings import (
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    RUNTIME_DOMAINS_WARP,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_active_tunnel,
    get_services_snapshot,
    is_autostart_installed,
    is_combo_running,
    is_geo_running,
    is_geo_updater_installed,
    is_warp_fully_up,
    is_warp_running,
    is_watchdog_running,
    remove_geo_updater_task,
    restart_combine_in_background,
    restart_combo_only,
    restart_geo_only,
    restart_singbox_only,
    restart_warp_only,
    start_combo_only,
    start_geo_only,
    start_telegram_only,
    start_warp_only,
    start_youtube_only,
    stop_combo_only,
    stop_geo_only,
    stop_telegram_only,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.platform_utils import edit_text_file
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
from ui.geo_ui import ensure_mode_rulesets, switch_geo_mode_flow
from ui.preflight import (
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    prepare_module_binaries,
)
from ui.shared import (
    ALL_SERVICE_IDS,
    GEO_MODE_LABELS,
    GEO_MODE_SHORT,
    SERVICE_DISPLAY_NAMES,
    TUNNEL_MODE_LABELS,
    TUNNEL_MODE_SHORT,
    console,
    format_combo_status_summary,
    format_service_status_markup,
    format_service_status_plain,
    get_active_modules,
    get_service_status,
    is_combo_available,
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
    st = load_state()
    tunnel = get_active_tunnel(st)
    if tunnel in COMBO_TUNNEL_MODES:
        if is_combo_running(st) or is_autostart_installed():
            if confirm_menu(prompt, default=True, console=console):
                if not ensure_no_active_foreign_tun():
                    return
                ok, msg = restart_combo_only(tunnel, modules)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    if is_warp_fully_up() or (tunnel == "warp" and is_autostart_installed()):
        if confirm_menu(prompt, default=True, console=console):
            if not ensure_no_active_foreign_tun():
                return
            ok, msg = restart_warp_only(modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def apply_warp_sni_change_to_running(modules: list[str]) -> None:
    _offer_restart_warp_if_running(modules, "Перезапустить WARP/связку с новым SNI прямо сейчас?")


def switch_tunnel_mode_flow() -> bool:
    """Switch active tunnel between standalone WARP, standalone Subscription, and seamless combos."""
    state = load_state()
    cur_tunnel = get_active_tunnel(state)
    combo_ready, missing = is_combo_available(state)
    default_idx = 0
    order = ("warp_geo", "geo_warp", "warp", "geo")
    if cur_tunnel in order:
        default_idx = order.index(cur_tunnel)

    subtitle_lines = [
        "В связке (WARP + Подписка) всегда работает вариант Б (Умная маршрутизация):",
        "AI/геоблок идёт через Подписку, пока она жива; остальное — по приоритету связки.",
    ]
    if not combo_ready:
        subtitle_lines.append(
            f"[yellow]Для связки не хватает модулей: {', '.join(missing)}.[/yellow]"
        )

    picked = select_menu(
        title="Выберите режим туннеля / связки:",
        options=[
            ("warp_geo", TUNNEL_MODE_LABELS["warp_geo"]),
            ("geo_warp", TUNNEL_MODE_LABELS["geo_warp"]),
            ("warp", TUNNEL_MODE_LABELS["warp"]),
            ("geo", TUNNEL_MODE_LABELS["geo"]),
            ("cancel", "Отмена"),
        ],
        default_index=default_idx,
        console=console,
        subtitle="\n".join(subtitle_lines),
        allow_esc=True,
        esc_value="cancel",
        box_title="РЕЖИМ ТУННЕЛЯ",
    )
    if picked == "cancel":
        return False

    if picked in COMBO_TUNNEL_MODES:
        if not combo_ready:
            console.print(
                f"[yellow][!] Для режима связки сначала установите и настройте оба модуля: WARP и Подписка "
                f"(сейчас не хватает: {', '.join(missing)}).[/yellow]"
            )
            return False

        ensure_mode_rulesets("smart", force=False)
        already_checked_ai = bool(state.get("geo_last_checked_ai", False))
        has_sources = bool(str(state.get("geo_sub_url") or "").strip() or (state.get("geo_manual_links") or []))
        if not already_checked_ai and has_sources:
            console.print(
                "[yellow][!] Ранее серверы Подписки отбирались БЕЗ проверки AI Studio и капчи Gemini.[/yellow]"
            )
            if confirm_menu(
                    "Перепрогнать отбор серверов с проверкой AI/геоблока прямо сейчас?",
                    default=True,
                    console=console,
            ):
                from bench.geo_picker import run_geo_picker

                ok, _, msg = run_geo_picker(console=console, save_on_success=True, check_geoblock=True)
                console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")

        fresh = load_state()
        modules = get_active_modules(fresh)
        fresh["active_tunnel"] = picked
        save_state(fresh)

        prepare_module_binaries(["warp", "geo"], force=False)
        if not ensure_no_active_foreign_tun():
            return True
        ok, msg = start_combo_only(picked, modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return ok

    if picked == "warp":
        if not is_module_installed("warp", state):
            console.print("[yellow][!] Модуль WARP ещё не установлен.[/yellow]")
            return False
        fresh = load_state()
        modules = get_active_modules(fresh)
        fresh["active_tunnel"] = "warp"
        save_state(fresh)
        prepare_module_binaries(["warp"], force=False)
        if not ensure_no_active_foreign_tun():
            return True
        ok, msg = start_warp_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return ok

    if picked == "geo":
        if not is_module_installed("geo", state):
            console.print("[yellow][!] Модуль Подписка ещё не установлен.[/yellow]")
            return False
        fresh = load_state()
        modules = get_active_modules(fresh)
        fresh["active_tunnel"] = "geo"
        save_state(fresh)
        prepare_module_binaries(["geo"], force=False)
        if not ensure_no_active_foreign_tun():
            return True
        ok, msg = start_geo_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return ok

    return False


def _change_modules_set() -> None:
    state = load_state()
    prev_modules = get_active_modules(state)
    modules = select_modules_menu(prev_modules)
    removed = [m for m in prev_modules if m not in modules]
    cur_tunnel = get_active_tunnel(state)

    if "youtube" in removed:
        for ln in stop_youtube_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
    if "telegram" in removed:
        for ln in stop_telegram_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
    if "warp" in removed:
        if cur_tunnel in ("warp", *COMBO_TUNNEL_MODES):
            for ln in stop_combo_only():
                console.print(f"  [cyan]• {ln}[/cyan]")
            state["active_tunnel"] = "geo" if ("geo" in modules and GEO_OUTBOUNDS_FILE.exists()) else ""
            cur_tunnel = state["active_tunnel"]
    if "geo" in removed:
        if cur_tunnel in ("geo", *COMBO_TUNNEL_MODES):
            stop_combo_only()
            state["active_tunnel"] = "warp" if ("warp" in modules and WARP_CONFIG_FILE.exists()) else ""
        if is_geo_updater_installed():
            console.print(f"  [yellow]{remove_geo_updater_task()}[/yellow]")

    state["enabled_modules"] = modules
    save_state(state)
    bundle = prepare_module_binaries(modules, force=False)

    tunnel = get_active_tunnel(load_state())
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        cfg_path = write_singbox_config(load_state(), modules, tunnel_mode=tunnel)
        ok, msg = validate_singbox_config(cfg_path)
        console.print(f"[{'green' if ok else 'red'}]Правила sing-box обновлены: {msg}[/{'green' if ok else 'red'}]")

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
        if is_combo_running(state):
            console.print("[green]WARP уже работает в составе связки (WARP + Подписка).[/green]")
            return
        if is_geo_running(state):
            console.print(
                "[yellow][i] Останавливаю Подписку — запускаю только WARP (для совместной работы выберите «Связка»).[/yellow]"
            )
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
        if is_combo_running(state):
            console.print("[green]Подписка уже работает в составе связки (WARP + Подписка).[/green]")
            return
        if is_warp_fully_up():
            console.print(
                "[yellow][i] Останавливаю WARP — запускаю только Подписку (для совместной работы выберите «Связка»).[/yellow]"
            )
        if not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["geo"], force=False)
        ok, msg = start_geo_only(modules)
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

    if module_id in ("warp", "geo") and is_combo_running(state):
        other_label = "Подписка" if module_id == "warp" else "WARP"
        choice = select_menu(
            title=f"{SERVICE_DISPLAY_NAMES[module_id]} работает в составе связки. Как поступить?",
            options=[
                ("stop_all", "Остановить всю связку (WARP + Подписка)"),
                ("switch_other",
                 f"Выключить только {SERVICE_DISPLAY_NAMES[module_id]} и перейти на «Только {other_label}»"),
                ("cancel", "Отмена"),
            ],
            default_index=0,
            console=console,
            allow_esc=True,
            esc_value="cancel",
            box_title="СВЯЗКА",
        )
        if choice == "cancel":
            return
        if choice == "stop_all":
            for ln in stop_combo_only():
                console.print(f"  [cyan]• {ln}[/cyan]")
            console.print("[yellow][OK] Связка (WARP + Подписка) остановлена.[/yellow]")
            return
        if module_id == "warp":
            ok, msg = start_geo_only(modules)
        else:
            ok, msg = start_warp_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return

    if module_id == "warp":
        if not is_warp_fully_up():
            console.print("[yellow]WARP уже остановлен.[/yellow]")
            return
        for ln in stop_warp_only():
            console.print(f"  [cyan]• {ln}[/cyan]")
        console.print(
            "[yellow][OK] WARP остановлен (теперь можно безопасно включать сторонний VPN или Подписку).[/yellow]")
        return

    if module_id == "geo":
        if not is_geo_running(state):
            console.print("[yellow]Подписка уже остановлена.[/yellow]")
            return
        ok, msg = stop_geo_only()
        console.print(f"[{'yellow' if ok else 'red'}]{msg}[/{'yellow' if ok else 'red'}]")


def _restart_service_action(module_id: str) -> None:
    state = load_state()
    modules = get_active_modules(state)
    active_tunnel = get_active_tunnel(state)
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

    if module_id in ("warp", "geo") and active_tunnel in COMBO_TUNNEL_MODES:
        if not is_combo_running(state) and not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["warp", "geo"], force=False)
        ok, msg = restart_combo_only(active_tunnel, modules)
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
        if not is_geo_running(state) and not ensure_no_active_foreign_tun():
            return
        prepare_module_binaries(["geo"], force=False)
        ok, msg = restart_geo_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _reinstall_service_action(module_id: str, ask_confirm: bool = True) -> None:
    name = SERVICE_DISPLAY_NAMES.get(module_id, module_id)
    if ask_confirm:
        notes = {
            "youtube": "Заново обновит компоненты и подберёт стратегию (список сайтов YouTube сохранится).",
            "telegram": "Создаст НОВЫЙ ключ прокси (старую ссылку в Telegram нужно будет заменить).",
            "warp": "Удалит конфиг WARP, выполнит полную перерегистрацию и переподберёт SNI (список сайтов сохранится).",
            "geo": "Заново спросит режим, URL/ключи и отберёт серверы (личный список доменов сохранится).",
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
        prev_tunnel = get_active_tunnel(load_state())
        keep_combo = prev_tunnel in COMBO_TUNNEL_MODES and GEO_OUTBOUNDS_FILE.exists()
        if setup_warp_module(bundle=None, is_reinstall=ask_confirm, run_preflight=True, set_active=(not keep_combo)):
            if ensure_no_active_foreign_tun():
                fresh_mods = get_active_modules(load_state())
                if keep_combo:
                    ok, msg = start_combo_only(prev_tunnel, fresh_mods)
                else:
                    ok, msg = start_warp_only(fresh_mods)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
                if ok:
                    verify_youtube_with_singbox(discover_bundle_paths(), fresh_mods)
        return

    if module_id == "geo":
        prev_tunnel = get_active_tunnel(load_state())
        keep_combo = prev_tunnel in COMBO_TUNNEL_MODES and WARP_CONFIG_FILE.exists()
        if setup_geo_module(run_preflight=True, set_active=(not keep_combo)):
            if ensure_no_active_foreign_tun():
                fresh_mods = get_active_modules(load_state())
                if keep_combo:
                    ok, msg = start_combo_only(prev_tunnel, fresh_mods)
                else:
                    ok, msg = start_geo_only(fresh_mods)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
                if ok:
                    verify_youtube_with_singbox(discover_bundle_paths(), fresh_mods)


def _handle_combo_card() -> None:
    """Card for WARP + Subscription failover combo (always accessible from Services menu)."""
    state = load_state()
    ready, missing = is_combo_available(state)
    if not ready:
        console.print(
            f"\n[yellow][!] Для работы связки сначала должны быть установлены оба модуля: WARP и Подписка.[/yellow]\n"
            f"[dim]Сейчас не хватает: {', '.join(missing)}.[/dim]"
        )
        pause_enter(console, "Нажмите Enter для возврата...")
        return

    while True:
        state = load_state()
        modules = get_active_modules(state)
        cur_tunnel = get_active_tunnel(state)
        is_combo_mode = cur_tunnel in COMBO_TUNNEL_MODES
        combo_running = is_combo_running(state)
        wd_state = "[green]работает[/green]" if is_watchdog_running() else "[dim]остановлен[/dim]"

        subtitle_lines = [
            f"Текущий режим: [cyan]{TUNNEL_MODE_SHORT.get(cur_tunnel, cur_tunnel or 'не задан')}[/cyan]",
            f"Статус связки: {format_combo_status_summary(state)} | Watchdog: {wd_state}",
            "[dim]В связке всегда используется вариант Б (AI/геоблок → Подписка, остальное → приоритет).[/dim]",
        ]

        action = select_menu(
            title="Связка (WARP + Подписка):",
            options=[
                ("mode", f"Выбрать режим / приоритет ({TUNNEL_MODE_SHORT.get(cur_tunnel, 'не задан')})"),
                ("start", "Вкл связку"),
                ("stop", "Выкл связку"),
                ("restart", "Перезапустить связку"),
                ("back", "Назад"),
            ],
            default_index=0 if not is_combo_mode else (1 if not combo_running else 2),
            console=console,
            subtitle="\n".join(subtitle_lines),
            allow_esc=True,
            esc_value="back",
            box_title="СВЯЗКА",
        )

        if action == "back":
            return
        if action == "mode":
            switch_tunnel_mode_flow()
        elif action == "start":
            target_mode = cur_tunnel if cur_tunnel in COMBO_TUNNEL_MODES else "warp_geo"
            if not ensure_no_active_foreign_tun():
                continue
            ensure_mode_rulesets("smart", force=False)
            prepare_module_binaries(["warp", "geo"], force=False)
            ok, msg = start_combo_only(target_mode, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        elif action == "stop":
            if not combo_running and not is_warp_fully_up():
                console.print("[yellow]Связка уже остановлена.[/yellow]")
                continue
            for ln in stop_combo_only():
                console.print(f"  [cyan]• {ln}[/cyan]")
            console.print("[yellow][OK] Связка (WARP + Подписка) остановлена.[/yellow]")
        elif action == "restart":
            target_mode = cur_tunnel if cur_tunnel in COMBO_TUNNEL_MODES else "warp_geo"
            if not combo_running and not ensure_no_active_foreign_tun():
                continue
            prepare_module_binaries(["warp", "geo"], force=False)
            ok, msg = restart_combo_only(target_mode, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def _handle_service_card(module_id: str) -> None:
    """BIOS-style card for a single service with Вкл / Выкл / Перезапустить / Переустановить."""
    title_name = SERVICE_DISPLAY_NAMES.get(module_id, module_id)
    while True:
        state = load_state()
        status = get_service_status(module_id, state)
        status_markup = format_service_status_markup(status)
        active_tunnel = get_active_tunnel(state)

        subtitle_lines = [f"Статус: {status_markup}"]
        if module_id == "youtube" and status != "not_installed":
            subtitle_lines.append(f"Стратегия: [cyan]{state.get('selected_strategy_name') or '?'}[/cyan]")
        elif module_id == "telegram" and status != "not_installed":
            link = get_tg_proxy_link(int(state.get("tg_port") or 1443), str(state.get("tg_secret") or ""))
            subtitle_lines.append(f"Ссылка: [yellow]{link}[/yellow]")
        elif module_id == "warp":
            if status != "not_installed":
                subtitle_lines.append(f"SNI: [cyan]{state.get('warp_sni') or '?'}[/cyan]")
            if active_tunnel in COMBO_TUNNEL_MODES:
                subtitle_lines.append(f"Связка: {format_combo_status_summary(state)}")
            elif is_geo_running(state):
                subtitle_lines.append("[yellow]Сейчас работает Подписка — «Вкл» остановит её и запустит WARP.[/yellow]")
        elif module_id == "geo":
            if active_tunnel in COMBO_TUNNEL_MODES:
                subtitle_lines.append(f"Связка: {format_combo_status_summary(state)} (всегда режим Б)")
            else:
                cur_mode = str(state.get("geo_mode") or "smart")
                subtitle_lines.append(f"Режим: [cyan]{GEO_MODE_LABELS.get(cur_mode, cur_mode)}[/cyan]")
                if is_warp_fully_up():
                    subtitle_lines.append(
                        "[yellow]Сейчас работает WARP — «Вкл» остановит его и запустит Подписку.[/yellow]")
            if status != "not_installed":
                subtitle_lines.append(
                    f"Сохранено серверов: [cyan]{state.get('geo_last_ok_count') or 0}/{state.get('geo_last_total_count') or 0}[/cyan]"
                )

        options: list[tuple[str, str]] = [
            ("start", "Вкл"),
            ("stop", "Выкл"),
            ("restart", "Перезапустить"),
            ("reinstall", "Переустановить"),
        ]
        if module_id == "telegram" and status != "not_installed":
            options.append(("tg_link", "Открыть / скопировать ссылку tg://proxy"))
        if module_id == "geo":
            if active_tunnel in COMBO_TUNNEL_MODES:
                options.append(("geo_mode", "Режим маршрутизации (в связке всегда Б)"))
            else:
                cur_mode = str(state.get("geo_mode") or "smart")
                options.append(("geo_mode", f"Переключить режим ({GEO_MODE_SHORT.get(cur_mode, cur_mode)})"))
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
        elif action == "geo_mode":
            switch_geo_mode_flow()


def handle_services_control_menu() -> None:
    """List ALL 4 services + always-visible WARP+Subscription Combo card + Restart All + Change Modules Set."""
    while True:
        state = load_state()
        active_modules = get_active_modules(state)
        snap = get_services_snapshot(active_modules, state=state)
        active_tunnel = get_active_tunnel(state)
        combo_ready, _ = is_combo_available(state)

        opts: list[tuple[str, str]] = []
        status_parts: list[str] = []
        for mid in ALL_SERVICE_IDS:
            display = SERVICE_DISPLAY_NAMES.get(mid, mid)
            st_key = get_service_status(mid, state, snap)
            extra = ""
            if mid == "geo" and st_key != "not_installed":
                if active_tunnel in COMBO_TUNNEL_MODES:
                    extra = " (связка: режим Б)"
                else:
                    cur_mode = str(state.get("geo_mode") or "smart")
                    extra = f" ({GEO_MODE_SHORT.get(cur_mode, cur_mode)})"
            opts.append((mid, f"{display:<10} {format_service_status_plain(st_key)}{extra}"))
            status_parts.append(f"{display}: {format_service_status_markup(st_key)}")

        if not combo_ready:
            combo_label = "Связка (WARP + Подписка) [НУЖНЫ ОБА МОДУЛЯ]"
        elif active_tunnel in COMBO_TUNNEL_MODES and is_combo_running(state):
            combo_label = f"Связка (WARP + Подписка) [РАБОТАЕТ] ({TUNNEL_MODE_SHORT.get(active_tunnel, active_tunnel)})"
        elif active_tunnel in COMBO_TUNNEL_MODES:
            combo_label = f"Связка (WARP + Подписка) [ОСТАНОВЛЕНА] ({TUNNEL_MODE_SHORT.get(active_tunnel, active_tunnel)})"
        else:
            combo_label = "Связка (WARP + Подписка) [НЕ АКТИВНА]"

        opts.extend([
            ("combo", combo_label),
            ("restart_all", "Перезапустить все сервисы"),
            ("modules", "Изменить набор модулей"),
            ("back", "Назад в главное меню"),
        ])

        extra_line = (
            f"\nСвязка: {format_combo_status_summary(state, snap)}"
            if active_tunnel in COMBO_TUNNEL_MODES
            else "\n[dim]WARP и Подписка можно запускать отдельно или в связке с автопереключением.[/dim]"
        )

        picked = select_menu(
            title="Управление сервисами:",
            options=opts,
            default_index=0,
            console=console,
            subtitle=" | ".join(status_parts) + extra_line,
            allow_esc=True,
            esc_value="back",
            box_title="СЕРВИСЫ",
        )

        if picked == "back":
            return

        if picked == "combo":
            _handle_combo_card()
            continue

        if picked in ALL_SERVICE_IDS:
            _handle_service_card(picked)
            continue

        if picked == "restart_all":
            if not active_modules:
                console.print("[yellow]Нет установленных сервисов для перезапуска.[/yellow]")
                continue
            tunnel = get_active_tunnel(state)
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES) and not ensure_no_active_foreign_tun():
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
    """Explicit Start / Stop / Restart menu for WARP only."""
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
            title="Управление WARP:",
            options=[
                ("start", "Запустить WARP"),
                ("stop", "Остановить WARP"),
                ("restart", "Перезапустить WARP"),
                ("back", "Назад"),
            ],
            default_index=0 if not (u_alive and sb_alive and tun_up) else 2,
            console=console,
            subtitle=(
                f"Состояние WARP: {status_line}\n"
                "Затрагивает только WARP (YouTube и Telegram продолжают работать)."
            ),
            allow_esc=True,
            esc_value="back",
            box_title="WARP",
        )

        if sub == "back":
            return

        if sub == "stop":
            for ln in stop_warp_only():
                console.print(f"  [cyan]• {ln}[/cyan]")
            console.print("[green][OK] WARP остановлен.[/green]")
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
                ("geosite", "Изменить расширенные списки заблокированных сайтов"),
                ("edit_domains", f"Открыть {RUNTIME_DOMAINS_WARP.name}"),
                ("back", "Назад"),
            ],
            default_index=0,
            console=console,
            subtitle=(
                f"Текущий SNI: {state.get('warp_sni')} | Топ-3: {top_str}\n"
                f"Списки: {', '.join(state.get('warp_geosites') or ['russia_inside'])}"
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
                tunnel = get_active_tunnel(st)
                target = tunnel if tunnel in COMBO_TUNNEL_MODES else "warp"
                cfg_path = write_singbox_config(st, cur_mods, tunnel_mode=target)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                apply_warp_sni_change_to_running(cur_mods)
        elif sub == "geosite":
            geosites = select_warp_geosites_menu(state.get("warp_geosites") or ["russia_inside"], cur_mods)
            state["warp_geosites"] = geosites
            save_state(state)
            download_selected_rulesets(geosites, console=console)
            tunnel = get_active_tunnel(state)
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
                cfg_path = write_singbox_config(state, cur_mods, tunnel_mode=tunnel)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                if ok and tunnel in ("warp", *COMBO_TUNNEL_MODES):
                    _offer_restart_warp_if_running(cur_mods, "Перезапустить WARP/связку, чтобы применить новые списки?")
        elif sub == "edit_domains":
            if edit_text_file(RUNTIME_DOMAINS_WARP, console):
                fresh_state = load_state()
                fresh_mods = get_active_modules(fresh_state)
                tunnel = get_active_tunnel(fresh_state)
                if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
                    cfg_path = write_singbox_config(fresh_state, fresh_mods, tunnel_mode=tunnel)
                    ok, msg = validate_singbox_config(cfg_path)
                    console.print(
                        f"[{'green' if ok else 'red'}]Конфиг sing-box обновлён: {msg}[/{'green' if ok else 'red'}]")
                    if ok and tunnel in ("warp", *COMBO_TUNNEL_MODES):
                        _offer_restart_warp_if_running(
                            fresh_mods,
                            "Перезапустить WARP/связку, чтобы применить обновлённый список доменов?",
                        )
                    elif ok and tunnel == "geo" and is_geo_running(fresh_state):
                        restart_singbox_only(fresh_mods, tunnel_mode="geo")
