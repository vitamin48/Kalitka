from __future__ import annotations

import sys

from rich.panel import Panel

from config.settings import (
    COMBO_TUNNEL_MODES,
    is_admin,
    load_state,
    relaunch_as_admin,
    setup_logging,
    shutdown_logging,
)
from core.orchestrator import get_active_tunnel, get_services_snapshot, is_autostart_installed
from core.platform_utils import IS_LINUX, IS_WINDOWS
from core.ui_widgets import confirm_menu, select_menu
from core.updater import sync_runtime_configs
from ui.diagnostics import run_diagnostics_wizard, run_startup_warp_check
from ui.settings_menu import run_settings_menu
from ui.shared import (
    ALL_SERVICE_IDS,
    CHANNEL_HANDLE,
    GEO_MODE_SHORT,
    SERVICE_DISPLAY_NAMES,
    console,
    format_combo_status_summary,
    format_service_status_markup,
    get_active_modules,
    get_service_status,
    is_any_module_configured,
    open_channel,
)
from ui.warp_ui import handle_services_control_menu
from ui.wizard import run_first_run_wizard


def _run_support_menu() -> None:
    while True:
        choice = select_menu(
            title="Поддержка, задать вопрос:",
            options=[
                ("ask", f"Задать вопрос в Telegram-канале проекта ({CHANNEL_HANDLE})"),
                ("home", "Назад в главное меню"),
            ],
            default_index=0,
            console=console,
            allow_esc=True,
            esc_value="home",
            box_title="ПОДДЕРЖКА",
        )
        if choice == "home":
            return
        if choice == "ask":
            open_channel(direct=True)


def main() -> int:
    if not (IS_WINDOWS or IS_LINUX):
        console.print("[red]Поддерживаются только Windows 10/11 и Linux (Ubuntu).[/red]")
        return 1

    if not is_admin():
        prompt_title = (
            "Перезапустить от имени администратора?"
            if IS_WINDOWS
            else "Перезапустить с правами суперпользователя (sudo)?"
        )
        warn_text = (
            "[yellow]Для работы Kalitka требуются права администратора (UAC).[/yellow]"
            if IS_WINDOWS
            else "[yellow]Для работы Kalitka требуются права root (sudo).[/yellow]"
        )
        console.print(warn_text)
        if confirm_menu(prompt_title, default=True, console=console):
            if relaunch_as_admin():
                return 0
        return 1

    setup_logging()
    sync_runtime_configs()

    console.clear()
    os_label = "Windows 10/11" if IS_WINDOWS else "Linux / Ubuntu"
    console.print(Panel.fit(
        "[bold cyan]Kalitka[/bold cyan]\n"
        f"Простая настройка стабильной работы YouTube, Telegram и сайтов ({os_label})",
        border_style="cyan",
    ))

    run_startup_warp_check()

    # First launch: go straight to module selection with no intermediate settings menu
    if not is_any_module_configured(load_state(), autostart_installed=is_autostart_installed()):
        first_res = run_first_run_wizard()
        if first_res == "exit":
            shutdown_logging()
            return 0

    while True:
        st = load_state()
        modules = get_active_modules(st)
        snap = get_services_snapshot(modules, state=st)
        active_tunnel = get_active_tunnel(st)

        status_badges = [
            f"{SERVICE_DISPLAY_NAMES[mid]}: {format_service_status_markup(get_service_status(mid, st, snap))}"
            for mid in ALL_SERVICE_IDS
        ]
        extra_note = ""
        if active_tunnel in COMBO_TUNNEL_MODES:
            extra_note = f" | Связка: {format_combo_status_summary(st, snap)}"
        elif active_tunnel == "geo" and snap.service_states.get("geo"):
            gm = str(st.get("geo_mode") or "smart")
            extra_note = f" | Режим: [cyan]{GEO_MODE_SHORT.get(gm, gm)}[/cyan]"
        subtitle = (
                " | ".join(status_badges)
                + f"\nАвтозапуск: {'[green]Да[/green]' if snap.autostart_installed else '[dim]Нет[/dim]'}{extra_note}"
        )

        mode = select_menu(
            title="Выберите действие:",
            options=[
                ("services", "Управление сервисами"),
                ("diag", "Диагностика, логи"),
                ("settings", "Настройки"),
                ("support", "Поддержка, задать вопрос..."),
                ("exit", "Выход"),
            ],
            default_index=0,
            console=console,
            subtitle=subtitle,
            allow_esc=False,
            box_title="МЕНЮ",
        )

        if mode == "services":
            handle_services_control_menu()
            continue

        if mode == "diag":
            run_diagnostics_wizard()
            continue

        if mode == "settings":
            if run_settings_menu() == "exit":
                shutdown_logging()
                return 0
            continue

        if mode == "support":
            _run_support_menu()
            continue

        if mode == "exit":
            if confirm_menu("Вы действительно хотите закрыть Kalitka?", default=True, console=console):
                shutdown_logging()
                return 0


if __name__ == "__main__":
    raise SystemExit(main())
