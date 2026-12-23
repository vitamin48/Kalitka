from __future__ import annotations

import subprocess

from config.settings import RUNTIME_DOMAINS_WARP, WARP_CONFIG_FILE, load_state, save_state
from core.orchestrator import (
    is_autostart_installed,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_warp_running,
    is_youtube_running,
    restart_combine_in_background,
    restart_warp_only,
    start_telegram_only,
    start_warp_only,
    start_youtube_only,
    stop_telegram_only,
    stop_warp_only,
    stop_youtube_only,
)
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import download_selected_rulesets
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
from ui.shared import console, get_active_modules, select_warp_geosites_menu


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


def handle_services_control_menu() -> None:
    """Independent 1-click toggle (Start/Stop) for YouTube, Telegram, and WARP (+Геоблок) + Restart All."""
    while True:
        state = load_state()
        modules = get_active_modules(state)

        yt_on = is_youtube_running()
        tg_on = is_telegram_proxy_running()
        warp_on = is_warp_fully_up()
        geo_note = " (+Геоблок)" if "geo" in modules else ""

        opts: list[tuple[str, str]] = []
        if "youtube" in modules or state.get("selected_strategy_name"):
            opts.append((
                "toggle_yt",
                f"YouTube  [{'РАБОТАЕТ' if yt_on else 'ОСТАНОВЛЕН'}] — {'Остановить' if yt_on else 'Включить'}",
            ))
        if "telegram" in modules or state.get("tg_secret"):
            opts.append((
                "toggle_tg",
                f"Telegram [{'РАБОТАЕТ' if tg_on else 'ОСТАНОВЛЕН'}] — {'Остановить' if tg_on else 'Включить'}",
            ))
        if "warp" in modules or WARP_CONFIG_FILE.exists():
            opts.append((
                "toggle_warp",
                f"WARP{geo_note:<10} [{'РАБОТАЕТ' if warp_on else 'ОСТАНОВЛЕН'}] — {'Остановить' if warp_on else 'Включить'}",
            ))

        if modules:
            opts.append(("restart_all", "Перезапустить все выбранные сервисы"))
        opts.append(("back", "Назад в Главное меню"))

        status_parts = []
        if "youtube" in modules:
            status_parts.append(f"YouTube: {'[green]Работает[/green]' if yt_on else '[red]Остановлен[/red]'}")
        if "telegram" in modules:
            status_parts.append(f"Telegram: {'[green]Работает[/green]' if tg_on else '[red]Остановлен[/red]'}")
        if "warp" in modules:
            status_parts.append(f"WARP{geo_note}: {'[green]Работает[/green]' if warp_on else '[red]Остановлен[/red]'}")

        sub = select_menu(
            title="Управление сервисами (нажмите Enter для включения/остановки):",
            options=opts,
            default_index=0,
            console=console,
            subtitle=(" | ".join(status_parts) + "\n" if status_parts else "")
                     + "Остановка действует в текущей сессии и не удаляет автозапуск.",
            allow_esc=True,
            esc_value="back",
            box_title="СЕРВИСЫ",
        )

        if sub == "back":
            return

        if sub == "toggle_yt":
            if yt_on:
                for ln in stop_youtube_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
                console.print("[yellow][OK] YouTube остановлен.[/yellow]")
            else:
                if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
                    continue
                bundle = prepare_module_binaries(["youtube"], force=False)
                ok, msg = start_youtube_only(bundle)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif sub == "toggle_tg":
            if tg_on:
                for ln in stop_telegram_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
                console.print("[yellow][OK] Telegram-прокси остановлен.[/yellow]")
            else:
                prepare_module_binaries(["telegram"], force=False)
                ok, msg = start_telegram_only()
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
                if ok:
                    st = load_state()
                    link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
                    console.print(f"  [dim]Ссылка для Telegram: {link}[/dim]")

        elif sub == "toggle_warp":
            if warp_on:
                for ln in stop_warp_only():
                    console.print(f"  [cyan]• {ln}[/cyan]")
                extra = " и Геоблок" if "geo" in modules else ""
                console.print(
                    f"[yellow][OK] WARP{extra} остановлен (теперь можно безопасно включать сторонний VPN).[/yellow]")
            else:
                if not ensure_no_active_foreign_tun():
                    continue
                prepare_module_binaries(["warp"], force=False)
                ok, msg = start_warp_only(modules)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
                if ok:
                    wport = int(state.get("warp_socks_port") or 1080)
                    wok, colo, loc, _ = check_warp_via_socks(wport, measure_speed=False)
                    if wok:
                        console.print(
                            f"[bold green][OK] Связь через WARP подтверждена (узел {colo}, {loc})![/bold green]")

        elif sub == "restart_all":
            if "warp" in modules and not ensure_no_active_foreign_tun():
                continue
            if not ensure_no_competitors(allow_own_winws2=True, interactive_kill=True):
                continue
            bundle = prepare_module_binaries(modules, force=False)
            ok, msg = restart_combine_in_background(bundle, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def handle_warp_control_menu() -> None:
    """Explicit Start / Stop / Restart menu for WARP only (leaves winws2 & tg-ws-proxy untouched)."""
    while True:
        state = load_state()
        modules = get_active_modules(state)
        u_alive, sb_alive, tun_up = is_warp_running()
        warp_port = int(state.get("warp_socks_port") or 1080)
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
                wok, colo, loc, _ = check_warp_via_socks(warp_port, measure_speed=False)
                if wok:
                    console.print(f"[bold green][OK] Связь через WARP подтверждена (узел {colo}, {loc})![/bold green]")
                else:
                    console.print(
                        "[yellow][!] Локальный туннель поднят, но тест trace не ответил — при необходимости смените SNI в Настройках.[/yellow]")


def handle_warp_settings_submenu(modules: list[str] | None = None) -> None:
    while True:
        state = load_state()
        cur_mods = get_active_modules(state)
        top3 = list(state.get("warp_top_snis") or [])
        top_str = ", ".join(f"{x.get('sni')} ({x.get('speed_mbps')} Мбит/с)" for x in top3) if top3 else "не сохранён"
        sub = select_menu(
            title="Настройки Cloudflare WARP:",
            options=[
                ("warp_ctrl", "WARP (Запуск / Остановка / Перезапуск)"),
                ("switch_sni", "Быстро переключить SNI из сохранённых (топ-3)"),
                ("tune", "Подобрать SNI заново и зарегистрировать/обновить WARP"),
                ("geosite", "Изменить расширенные geosite-списки (чекбоксы)"),
                ("edit_domains", f"Открыть {RUNTIME_DOMAINS_WARP.name} в Блокноте и пересобрать sing-box"),
                ("back", "Назад в Настройки"),
            ],
            default_index=0,
            console=console,
            subtitle=(
                f"Текущий SNI: {state.get('warp_sni')} | Топ-3: {top_str}\n"
                f"Geosite: {', '.join(state.get('warp_geosites') or ['russia_inside'])}"
            ),
            allow_esc=True,
            esc_value="back",
            box_title="НАСТРОЙКИ",
        )
        if sub == "back":
            return
        if sub == "warp_ctrl":
            handle_warp_control_menu()
        elif sub == "switch_sni":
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
