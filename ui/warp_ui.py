from __future__ import annotations

import subprocess

from config.settings import RUNTIME_DOMAINS_WARP, load_state, save_state
from core.orchestrator import (
    is_autostart_installed,
    is_warp_running,
    restart_warp_only,
    start_warp_only,
    stop_warp_only,
)
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.warp import (
    check_warp_via_socks,
    ensure_warp_registered,
    pick_best_warp_profile,
    switch_warp_sni_from_top,
)
from ui.preflight import ensure_no_active_foreign_tun, ensure_no_vpn_conflicts, prepare_module_binaries
from ui.shared import console, select_warp_geosites_menu


def apply_warp_sni_change_to_running(modules: list[str]) -> None:
    u_alive, sb_alive, _ = is_warp_running()
    if u_alive or sb_alive or is_autostart_installed():
        if confirm_menu("Перезапустить WARP с новым SNI прямо сейчас?", default=True, console=console):
            if not ensure_no_active_foreign_tun():
                return
            ok, msg = restart_warp_only(modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def handle_warp_control_menu() -> None:
    """Explicit Start / Stop / Restart menu for WARP only (leaves winws2 & tg-ws-proxy untouched)."""
    while True:
        state = load_state()
        modules = list(state.get("enabled_modules") or [])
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
                ("back", "Назад в Главное меню"),
            ],
            default_index=0 if not (u_alive and sb_alive and tun_up) else 2,
            console=console,
            subtitle=(
                f"Состояние WARP: {status_line}\n"
                "Затрагивает только WARP (YouTube, Discord и Telegram продолжают работать).\n"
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
                "[green][OK] WARP остановлен (YouTube/Discord/Telegram не затронуты). Теперь можно безопасно включать сторонний VPN.[/green]")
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


def handle_warp_settings_submenu(modules: list[str]) -> None:
    while True:
        state = load_state()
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
                apply_warp_sni_change_to_running(modules)
        elif sub == "tune":
            stop_warp_only()
            bundle = prepare_module_binaries(["warp"], force=False)
            if not ensure_no_vpn_conflicts():
                continue
            if ensure_warp_registered(bundle, console):
                pick_best_warp_profile(console)
                st = load_state()
                if "warp" not in (st.get("enabled_modules") or []):
                    st["enabled_modules"] = list(st.get("enabled_modules") or []) + ["warp"]
                    save_state(st)
                download_selected_rulesets(st.get("warp_geosites") or ["russia_inside"], console=console)
                cfg_path = write_singbox_config(st, st["enabled_modules"])
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                apply_warp_sni_change_to_running(st["enabled_modules"])
        elif sub == "geosite":
            geosites = select_warp_geosites_menu(state.get("warp_geosites") or ["russia_inside"], modules)
            state["warp_geosites"] = geosites
            save_state(state)
            download_selected_rulesets(geosites, console=console)
            cfg_path = write_singbox_config(state, modules)
            ok, msg = validate_singbox_config(cfg_path)
            console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
        elif sub == "edit_domains":
            try:
                subprocess.Popen(["notepad.exe", str(RUNTIME_DOMAINS_WARP)])
                pause_enter(console,
                            "Отредактируйте файл в Блокноте, сохраните и нажмите Enter для пересборки sing-box...")
                cfg_path = write_singbox_config(load_state(), modules)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(
                    f"[{'green' if ok else 'red'}]Конфиг sing-box обновлён: {msg}[/{'green' if ok else 'red'}]")
            except Exception as exc:
                console.print(f"[red]Не удалось открыть Блокнот: {exc}[/red]")
