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
    get_combine_status,
    is_autostart_installed,
    is_warp_running,
)
from core.ui_widgets import confirm_menu, select_menu
from core.updater import sync_runtime_configs
from ui.diagnostics import run_diagnostics_wizard, run_startup_warp_check
from ui.settings_menu import run_settings_menu
from ui.shared import CHANNEL_URL, console
from ui.warp_ui import handle_warp_control_menu
from ui.wizard import run_automatic_wizard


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
        "Единый комбайн: YouTube + Discord + Telegram + Cloudflare WARP (sing-box)",
        border_style="cyan",
    ))

    run_startup_warp_check()

    while True:
        st = load_state()
        modules = list(st.get("enabled_modules") or [])
        running = get_combine_status()
        active_bins = [k for k, v in running.items() if v]
        u_alive, sb_alive, tun_up = is_warp_running()
        warp_active = u_alive and sb_alive and tun_up

        has_warp = ("warp" in modules) or WARP_CONFIG_FILE.exists() or u_alive or sb_alive

        menu_opts: list[tuple[str, str]] = [
            ("auto", "Автоматическая настройка (выбор модулей чекбоксами — рекомендуется)"),
        ]
        if has_warp:
            warp_badge = "РАБОТАЕТ" if warp_active else "ОСТАНОВЛЕН"
            menu_opts.append(("warp_ctrl", f"WARP (Запуск / Остановка / Перезапуск) [{warp_badge}]"))
        menu_opts.extend([
            ("settings", "Настройки (тонкое управление модулями, стратегиями и службами)"),
            ("diag", "Диагностика (проверка всех активных модулей и DNS)"),
            ("exit", "Выход"),
        ])

        mod_label = ", ".join(modules) if modules else "не выбраны"
        subtitle = (
            f"Модули: [cyan]{mod_label}[/cyan] | "
            f"Работают: [green]{', '.join(active_bins) if active_bins else 'нет'}[/green] | "
            f"Автозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'}\n"
            f"Канал обновлений и связи: [dim]{CHANNEL_URL}[/dim]"
        )

        mode = select_menu(
            title="Выберите режим работы:",
            options=menu_opts,
            default_index=0,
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

        if mode == "warp_ctrl":
            handle_warp_control_menu()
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
