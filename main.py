from __future__ import annotations

import sys

from rich.panel import Panel

from config.settings import (
    WARP_CONFIG_FILE,
    is_admin,
    load_state,
    relaunch_as_admin,
    setup_logging,
    shutdown_logging,
)
from core.orchestrator import (
    is_autostart_installed,
    is_telegram_proxy_running,
    is_warp_fully_up,
    is_youtube_running,
    restart_combine_in_background,
    start_telegram_only,
    start_warp_only,
    start_youtube_only,
)
from core.ui_widgets import confirm_menu, select_menu
from core.updater import discover_bundle_paths, sync_runtime_configs
from ui.diagnostics import run_diagnostics_wizard, run_startup_warp_check
from ui.preflight import ensure_no_active_foreign_tun, ensure_no_competitors, prepare_module_binaries
from ui.settings_menu import run_settings_menu
from ui.shared import CHANNEL_URL, SERVICE_DISPLAY_NAMES, console, get_active_modules
from ui.warp_ui import handle_services_control_menu
from ui.wizard import run_automatic_wizard


def _get_service_states(modules: list[str]) -> tuple[dict[str, bool], list[str]]:
    states: dict[str, bool] = {}
    if "youtube" in modules:
        states["youtube"] = is_youtube_running()
    if "telegram" in modules:
        states["telegram"] = is_telegram_proxy_running()
    if "warp" in modules:
        states["warp"] = is_warp_fully_up()
    stopped = [m for m, alive in states.items() if not alive]
    return states, stopped


def _start_stopped_services(modules: list[str], stopped: list[str]) -> None:
    if "warp" in stopped and not ensure_no_active_foreign_tun():
        return
    if "youtube" in stopped and not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
        return

    bundle = prepare_module_binaries(stopped, force=False) if stopped else discover_bundle_paths()
    if "youtube" in stopped:
        ok, msg = start_youtube_only(bundle)
        console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
    if "telegram" in stopped:
        ok, msg = start_telegram_only()
        console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
    if "warp" in stopped:
        ok, msg = start_warp_only(modules)
        console.print(f"  [{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def main() -> int:
    if sys.platform != "win32":
        console.print("[red]Поддерживается только Windows 10/11.[/red]")
        return 1

    if not is_admin():
        console.print("[yellow]Для работы Kalitka требуются права администратора (UAC).[/yellow]")
        if confirm_menu("Перезапустить от имени администратора?", default=True, console=console):
            if relaunch_as_admin():
                return 0
        return 1

    setup_logging()
    sync_runtime_configs()

    console.clear()
    console.print(Panel.fit(
        "[bold cyan]Kalitka[/bold cyan]\n"
        "Простая настройка стабильной работы YouTube, Telegram и сайтов (Windows 10/11)",
        border_style="cyan",
    ))

    run_startup_warp_check()

    while True:
        st = load_state()
        modules = get_active_modules(st)
        is_configured = bool(modules) and (
                bool(st.get("selected_strategy_name"))
                or bool(st.get("tg_secret"))
                or WARP_CONFIG_FILE.exists()
                or is_autostart_installed()
        )

        if not is_configured:
            subtitle = (
                "Сервисы ещё не настроены.\n"
                f"Канал обновлений и связи: [dim]{CHANNEL_URL}[/dim]"
            )
            mode = select_menu(
                title="Выберите режим работы:",
                options=[
                    ("auto", "Быстрая настройка (выбор сервисов галочками — рекомендуется)"),
                    ("settings", "Дополнительные настройки (для опытных)"),
                    ("exit", "Выход"),
                ],
                default_index=0,
                console=console,
                subtitle=subtitle,
                allow_esc=False,
                box_title="МЕНЮ",
            )
        else:
            svc_states, stopped = _get_service_states(modules)
            status_badges = []
            for m in modules:
                name = SERVICE_DISPLAY_NAMES.get(m, m)
                status_badges.append(
                    f"{name}: {'[green]РАБОТАЕТ[/green]' if svc_states.get(m) else '[red]ОСТАНОВЛЕН[/red]'}"
                )

            warning_line = ""
            if stopped:
                stopped_names = ", ".join(SERVICE_DISPLAY_NAMES.get(m, m) for m in stopped)
                warning_line = f"\n[bold yellow][!] Остановлен(ы): {stopped_names} — нажмите «Включить всё».[/bold yellow]"

            subtitle = (
                    " | ".join(status_badges)
                    + f"\nАвтозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'} | Канал: [dim]{CHANNEL_URL}[/dim]"
                    + warning_line
            )

            if stopped:
                stopped_names = ", ".join(SERVICE_DISPLAY_NAMES.get(m, m) for m in stopped)
                primary_opt = ("start_missing", f"▶ Включить всё (запустить {stopped_names})")
                default_idx = 0
            else:
                primary_opt = ("restart_all", "↻ Перезапустить все сервисы")
                default_idx = 1

            mode = select_menu(
                title="Выберите действие:",
                options=[
                    primary_opt,
                    ("services", "Управление сервисами (отдельно вкл/выкл YouTube, Telegram, WARP)"),
                    ("diag", "Проверить связь (Диагностика и отчёт для разработчика)"),
                    ("auto", "Быстрая настройка / изменить выбранные сервисы"),
                    ("settings", "Дополнительные настройки (для продвинутых)"),
                    ("exit", "Выход"),
                ],
                default_index=default_idx,
                console=console,
                subtitle=subtitle,
                allow_esc=False,
                box_title="МЕНЮ",
            )

        if mode == "exit":
            if confirm_menu("Вы действительно хотите закрыть Kalitka?", default=True, console=console):
                shutdown_logging()
                return 0
            continue

        if mode == "start_missing":
            _, stopped = _get_service_states(modules)
            _start_stopped_services(modules, stopped)
            continue

        if mode == "restart_all":
            if "warp" in modules and not ensure_no_active_foreign_tun():
                continue
            if not ensure_no_competitors(allow_own_winws2=True, interactive_kill=True):
                continue
            bundle = prepare_module_binaries(modules, force=False)
            ok, msg = restart_combine_in_background(bundle, modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
            continue

        if mode == "services":
            handle_services_control_menu()
            continue

        if mode == "auto":
            nxt = run_automatic_wizard()
            if nxt == "settings":
                if run_settings_menu() == "exit":
                    shutdown_logging()
                    return 0
            elif nxt == "exit":
                if confirm_menu("Вы действительно хотите закрыть Kalitka?", default=True, console=console):
                    shutdown_logging()
                    return 0

        elif mode == "settings":
            if run_settings_menu() == "exit":
                shutdown_logging()
                return 0

        elif mode == "diag":
            nxt = run_diagnostics_wizard()
            if nxt == "auto":
                nxt2 = run_automatic_wizard()
                if nxt2 == "settings":
                    if run_settings_menu() == "exit":
                        shutdown_logging()
                        return 0
                elif nxt2 == "exit":
                    if confirm_menu("Вы действительно хотите закрыть Kalitka?", default=True, console=console):
                        shutdown_logging()
                        return 0
            elif nxt == "settings":
                if run_settings_menu() == "exit":
                    shutdown_logging()
                    return 0


if __name__ == "__main__":
    raise SystemExit(main())
