from __future__ import annotations

import logging
import os
import subprocess
import sys
import time

from rich.console import Console
from rich.panel import Panel

from bench.auto_picker import pick_best_strategy
from bench.blockcheck import run_blockcheck2_for_youtube
from bench.circular import test_circular_strategy
from bench.tester import YouTubeDeepTester
from config.settings import (
    APP_DIR,
    MAIN_LOG_FILE,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_STRATEGIES_FILE,
    WARP_CONFIG_FILE,
    is_admin,
    load_state,
    relaunch_as_admin,
    save_state,
    setup_logging,
    shutdown_logging,
)
from core.dns_helper import (
    DOH_PROVIDERS,
    detect_active_physical_adapter,
    diagnose_youtube_dns,
    enable_windows_doh,
    heal_network_adapter,
    probe_working_doh_provider,
)
from core.orchestrator import (
    get_combine_status,
    install_combine_autostart,
    is_adapter_up,
    is_any_combine_running,
    is_autostart_installed,
    is_warp_running,
    restart_warp_only,
    start_combine_foreground,
    start_warp_only,
    stop_all_combine_processes,
    stop_warp_only,
)
from core.process_guard import (
    check_competitors,
    get_active_foreign_tun_adapters,
    stop_competitors,
    stop_vpn_conflicts,
)
from core.report_builder import build_diagnostic_report, is_telegram_running
from core.security_check import (
    SecurityStatus,
    add_defender_exclusion,
    get_security_status,
    open_smart_app_control_settings,
)
from core.service import complete_uninstall, get_service_status, stop_and_delete_service
from core.shortcut import create_shortcuts, has_all_shortcuts, has_shortcuts, remove_shortcuts
from core.ui_widgets import (
    checkbox_menu,
    confirm_menu,
    offer_open_tg_link,
    pause_enter,
    select_menu,
)
from core.updater import (
    BundlePaths,
    check_and_update_bundle,
    check_and_update_deno,
    check_and_update_singbox,
    check_and_update_tg_proxy,
    check_and_update_usque,
    discover_bundle_paths,
    download_selected_rulesets,
    load_geosite_catalog,
    sync_runtime_configs,
)
from modules.discord import check_discord_reachable
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import (
    check_tg_proxy_alive,
    configure_telegram_module,
    ensure_tg_proxy_running,
    get_tg_proxy_link,
)
from modules.warp import (
    check_warp_via_socks,
    ensure_warp_registered,
    pick_best_warp_profile,
    switch_warp_sni_from_top,
)

console = Console()
logger = logging.getLogger(__name__)

CHANNEL_HANDLE = "@kalitka_one"
CHANNEL_URL = "https://t.me/kalitka_one"
CHANNEL_DIRECT_URL = "https://t.me/kalitka_one?direct"

MODULE_META = [
    ("youtube", "YouTube (Zapret 2 / winws2.exe)"),
    ("discord", "Discord (Zapret 2 / TCP + UDP STUN/Media)"),
    ("telegram", "Telegram (tg-ws-proxy-rs, 127.0.0.1:1443; с WARP звонки автоматически идут через WARP)"),
    ("warp", "Cloudflare WARP (usque MASQUE + единый TUN sing-box, russia_inside + domains_warp.txt)"),
]


def _needs_winws2(modules: list[str]) -> bool:
    return "youtube" in modules or "discord" in modules or "warp" in modules


def _open_url_safe(url: str) -> None:
    try:
        os.startfile(url)
    except Exception:
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "", url])
        except Exception as exc:
            logger.warning("Failed to open URL %s: %s", url, exc)


def select_modules_menu(current: list[str]) -> list[str]:
    return checkbox_menu(
        title="ВЫБОР МОДУЛЕЙ KALITKA",
        options=MODULE_META,
        default_selected=current or ["youtube"],
        console=console,
        subtitle="Стрелки ↑/↓ — выбор, Пробел — отметить, Enter — подтвердить.",
        require_one=True,
    )


def select_warp_geosites_menu(current: list[str], enabled_modules: list[str]) -> list[str]:
    catalog = load_geosite_catalog()
    if not catalog:
        return current
    options: list[tuple[str, str]] = []
    for item in catalog:
        cid = item["id"]
        label = item["name"]
        if cid == "youtube" and "youtube" in enabled_modules:
            label += " (уже в Zapret 2 — будет пропущен)"
        if cid == "discord" and "discord" in enabled_modules:
            label += " (уже в Zapret 2 — будет пропущен)"
        options.append((cid, label))

    return checkbox_menu(
        title="РАСШИРЕННЫЕ GEOSITE-СПИСКИ ДЛЯ WARP",
        options=options,
        default_selected=current,
        console=console,
        subtitle=f"Свой список доменов всегда читается из {RUNTIME_DOMAINS_WARP}",
        require_one=False,
    )


def ensure_no_vpn_conflicts() -> bool:
    """Used before initial strategy picking: warns about ANY running VPN process (even in tray)."""
    report = check_competitors(own_winws2_running=False)
    if not report.vpn_processes:
        return True

    vpn_list = ", ".join(f"{name} (PID {pid})" for pid, name in report.vpn_processes)
    console.print(f"\n[bold red][!] Обнаружены запущенные VPN-процессы: {vpn_list}[/bold red]")
    console.print(
        "[yellow]Перед первым подбором стратегий закройте эти VPN-приложения/службы (иначе тест будет ложным).[/yellow]")
    console.print(
        "[yellow]Если они останутся запущены, скрипт закроет/остановит их автоматически (сами программы НЕ удаляются).[/yellow]")
    pause_enter(console, "Закройте VPN и нажмите Enter для проверки...")

    recheck = check_competitors(own_winws2_running=False)
    if not recheck.vpn_processes:
        console.print("[green][OK] Конфликтующие VPN-процессы закрыты.[/green]")
        return True

    remaining = ", ".join(f"{name} (PID {pid})" for pid, name in recheck.vpn_processes)
    console.print(f"[yellow][*] Остались запущены: {remaining}. Останавливаю автоматически...[/yellow]")
    for act in stop_vpn_conflicts(recheck):
        console.print(f"  [cyan]• {act}[/cyan]")
    time.sleep(0.8)

    final_check = check_competitors(own_winws2_running=False)
    if not final_check.vpn_processes:
        console.print("[green][OK] Все конфликтующие VPN-процессы остановлены.[/green]")
        return True

    left = ", ".join(f"{name} (PID {pid})" for pid, name in final_check.vpn_processes)
    console.print(f"[red][!] Не удалось остановить: {left}. Закройте их вручную и повторите шаг.[/red]")
    return False


def ensure_no_active_foreign_tun() -> bool:
    """Ignores disconnected VPN in tray; checks ONLY if a foreign TUN adapter is currently UP."""
    tuns = get_active_foreign_tun_adapters()
    if not tuns:
        return True

    tun_list = ", ".join(f"{name} ({desc})" for name, desc in tuns)
    console.print(f"\n[bold yellow][!] Сейчас активен сторонний VPN-адаптер: {tun_list}[/bold yellow]")
    console.print(
        "[yellow]Нажмите «Отключить» в вашем VPN-клиенте (закрывать программу из трея не обязательно).[/yellow]")
    pause_enter(console, "Нажмите Enter после отключения VPN...")

    if not get_active_foreign_tun_adapters():
        console.print("[green][OK] Сторонний VPN отключён.[/green]")
        return True

    console.print("[red][!] Сторонний VPN-адаптер всё ещё активен — запуск WARP отменён во избежание конфликта.[/red]")
    return False


def ensure_no_competitors(allow_own_winws2: bool = False, interactive_kill: bool = True) -> bool:
    report = check_competitors(own_winws2_running=allow_own_winws2)
    if not report.has_conflicts:
        return True

    console.print("\n[bold red]ОБНАРУЖЕНЫ КОНКУРИРУЮЩИЕ ПРОЦЕССЫ / СЛУЖБЫ ОБХОДА DPI![/bold red]")
    for pid, name, exe in report.processes:
        console.print(f"  • Процесс: [bold]{name}[/bold] (PID {pid}) — {exe}")
    for svc_name, svc_disp in report.services:
        console.print(f"  • Служба:  [bold]{svc_name}[/bold] ({svc_disp})")
    if report.windivert_busy_by_other:
        console.print("  • Драйвер [bold]WinDivert[/bold] сейчас активен и занят другой программой.")

    if interactive_kill and confirm_menu(
            "Завершить/остановить найденные конкурирующие процессы и службы автоматически?", default=True,
            console=console):
        for act in stop_competitors(report):
            console.print(f"  [cyan]• {act}[/cyan]")
        time.sleep(0.5)
        if not check_competitors(own_winws2_running=allow_own_winws2).has_conflicts:
            console.print("[green][OK] Конкуренты остановлены.[/green]")
            return True
    console.print("[yellow]Завершите указанные программы/службы и повторите шаг.[/yellow]")
    return False


def ensure_sac_allows_execution(sec: SecurityStatus, strict_auto: bool = False) -> bool:
    if not sec.sac_blocking:
        return True
    console.print("\n[bold red]ВНИМАНИЕ: Включён Smart App Control![/bold red]")
    console.print(
        "[yellow]Windows 11 заблокирует неподписанные winws2.exe / deno.exe / sing-box.exe / usque.exe.[/yellow]")
    if confirm_menu("Открыть настройки Smart App Control сейчас?", default=True, console=console):
        open_smart_app_control_settings()
    if strict_auto:
        return confirm_menu("Вы отключили Smart App Control и хотите продолжить?", default=False, console=console)
    return confirm_menu("Всё равно попытаться продолжить?", default=False, console=console)


def ensure_defender_exclusion_auto() -> None:
    """Automatically add APP_DIR to Windows Defender exclusions (with clear console and log notice)."""
    sec = get_security_status()
    if sec.defender_realtime and sec.app_dir_excluded is False:
        ok, msg = add_defender_exclusion(APP_DIR)
        if ok:
            logger.info("Auto-added Windows Defender exclusion for %s", APP_DIR)
            console.print(
                f"  [green][OK][/green] Папка [bold]{APP_DIR}[/bold] автоматически добавлена в исключения Защитника Windows (удаляется при полном удалении).")
        else:
            logger.warning("Auto-add Defender exclusion failed: %s", msg)
            console.print(f"  [yellow][!][/yellow] Не удалось автоматически добавить исключение Защитника: {msg}")


def ensure_dns_ready() -> bool:
    diag = diagnose_youtube_dns("www.youtube.com")
    if diag.ok:
        console.print(f"[green][OK][/green] Системный DNS чист: www.youtube.com -> {', '.join(diag.system_ips[:2])}")
        return True

    if diag.is_spoofed:
        console.print("\n[bold red][!] ОБНАРУЖЕНА ПОДМЕНА DNS (DNS HIJACKING)![/bold red]")
        console.print(f"[yellow]{diag.error}[/yellow]")
        adapter = detect_active_physical_adapter()
        doh_choice = diag.doh_provider
        if not doh_choice:
            probed = probe_working_doh_provider("www.youtube.com")
            if probed:
                doh_choice = probed[0]
        if adapter and doh_choice:
            provider_label = DOH_PROVIDERS[doh_choice]["label"]
            if confirm_menu(f"Включить {provider_label} (DoH) на '{adapter.alias}' автоматически?", default=True,
                            console=console):
                _, logs = enable_windows_doh(adapter, provider=doh_choice)
                for line in logs:
                    console.print(f"  [cyan]• {line}[/cyan]")
                time.sleep(1.0)
                diag2 = diagnose_youtube_dns("www.youtube.com")
                if diag2.ok:
                    console.print(f"[green][OK][/green] Подмена DNS устранена: {', '.join(diag2.system_ips[:2])}")
                    return True
        return confirm_menu("Продолжить без исправления DNS?", default=False, console=console)

    console.print(f"\n[bold red][!] Системный DNS не отвечает: {diag.error}[/bold red]")
    adapter = detect_active_physical_adapter()
    if adapter and confirm_menu(f"Очистить кэш DNS и перезапустить подключение '{adapter.alias}'?", default=True,
                                console=console):
        _, logs = heal_network_adapter(adapter)
        for line in logs:
            console.print(f"  [dim]• {line}[/dim]")
        diag2 = diagnose_youtube_dns("www.youtube.com")
        if diag2.ok:
            console.print(f"[green][OK][/green] DNS восстановлен: {', '.join(diag2.system_ips[:2])}")
            return True
    return confirm_menu("Продолжить без подтверждённого DNS?", default=False, console=console)


def handle_create_diagnostic_report() -> None:
    console.print("\n[cyan][*] Собираю обезличенный отчёт диагностики (до 20 МБ логов до упаковки)...[/cyan]")
    ok, zip_path, msg = build_diagnostic_report()
    console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
    if not ok or zip_path is None:
        return

    console.print(Panel(
        "Из архива автоматически удалены: имя пользователя Windows, внешний IP, домашний IP (192.168.x.x)\n"
        "и секретный ключ Telegram. Файл [bold]warp_config.json[/bold] (приватный ключ) в архив НЕ включён.\n\n"
        f"Отправьте файл в личку канала: [bold yellow]{CHANNEL_DIRECT_URL}[/bold yellow]\n"
        f"Новости и обновления проекта: [bold cyan]{CHANNEL_URL}[/bold cyan] ({CHANNEL_HANDLE})",
        title="[bold green]Отчёт готов к отправке[/bold green]",
        border_style="green",
    ))

    if is_telegram_running():
        if confirm_menu(f"Telegram запущен. Открыть чат {CHANNEL_DIRECT_URL} для отправки архива?", default=True,
                        console=console):
            _open_url_safe(CHANNEL_DIRECT_URL)
    else:
        console.print(
            f"[dim]Запустите Telegram и перетащите файл {zip_path.name} с Рабочего стола в {CHANNEL_DIRECT_URL}[/dim]")
        if confirm_menu(f"Всё равно открыть ссылку {CHANNEL_DIRECT_URL} (или канал {CHANNEL_HANDLE})?", default=False,
                        console=console):
            _open_url_safe(CHANNEL_DIRECT_URL)


def prepare_module_binaries(enabled_modules: list[str], force: bool = False) -> BundlePaths | None:
    sync_ok, sync_msg = sync_runtime_configs()
    console.print(f"  [{'green' if sync_ok else 'yellow'}]{sync_msg}[/{'green' if sync_ok else 'yellow'}]")

    bundle: BundlePaths | None = discover_bundle_paths()
    if _needs_winws2(enabled_modules):
        ensure_defender_exclusion_auto()
        upd_ok, upd_msg, bundle = check_and_update_bundle(force=force, console=console)
        console.print(f"  [{'green' if upd_ok else 'red'}]{upd_msg}[/{'green' if upd_ok else 'red'}]")

    if "youtube" in enabled_modules:
        d_ok, d_msg, _ = check_and_update_deno(force=force, console=console)
        console.print(f"  [{'green' if d_ok else 'yellow'}]{d_msg}[/{'green' if d_ok else 'yellow'}]")

    if "telegram" in enabled_modules:
        t_ok, t_msg, _ = check_and_update_tg_proxy(force=force, console=console)
        console.print(f"  [{'green' if t_ok else 'red'}]{t_msg}[/{'green' if t_ok else 'red'}]")

    if "warp" in enabled_modules:
        u_ok, u_msg, _ = check_and_update_usque(force=force, console=console)
        s_ok, s_msg, _ = check_and_update_singbox(force=force, console=console)
        console.print(f"  [{'green' if u_ok else 'red'}]{u_msg}[/{'green' if u_ok else 'red'}]")
        console.print(f"  [{'green' if s_ok else 'red'}]{s_msg}[/{'green' if s_ok else 'red'}]")

    return bundle


def run_startup_warp_check() -> None:
    """Read-only WARP health check on startup: warns without auto-restarting."""
    state = load_state()
    modules = list(state.get("enabled_modules") or [])
    if "warp" not in modules or not WARP_CONFIG_FILE.exists():
        return
    if not (is_autostart_installed() or is_any_combine_running()):
        return

    u_alive, sb_alive, tun_up = is_warp_running()
    warp_port = int(state.get("warp_socks_port") or 1080)

    if u_alive and sb_alive and tun_up:
        warp_ok, colo, loc, _ = check_warp_via_socks(warp_port, measure_speed=False)
        if warp_ok:
            console.print(
                f"[green][OK] Автопроверка WARP: работает штатно (узел {colo}, {loc}, kalitka-tun активен).[/green]")
            return

    console.print(
        "\n[bold yellow][!] Обнаружен сбой WARP или маршрутов TUN (возможно, включался сторонний VPN).[/bold yellow]")
    console.print(
        "[dim]Запустить или перезапустить WARP можно вручную через пункт «WARP (Запуск / Остановка / Перезапуск)» в Главном меню.[/dim]")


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
            title="УПРАВЛЕНИЕ WARP (USQUE + SING-BOX TUN)",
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


def run_foreground_combine(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    if "warp" in enabled_modules or _needs_winws2(enabled_modules):
        if not ensure_no_active_foreign_tun():
            return
    if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
        return

    state = load_state()
    console.print(f"\n[cyan]Запуск модулей:[/cyan] [bold]{', '.join(enabled_modules)}[/bold]")
    stop_all_combine_processes()
    procs = start_combine_foreground(bundle, enabled_modules)

    if "telegram" in enabled_modules:
        link = get_tg_proxy_link(int(state.get("tg_port") or 1443), str(state.get("tg_secret") or ""))
        offer_open_tg_link(link, console, delay_sec=1.5)

    console.print("[dim]Kalitka работает. Для остановки всех модулей нажмите Ctrl+C.[/dim]")
    try:
        while any(p.poll() is None for p in procs):
            time.sleep(0.6)
    except KeyboardInterrupt:
        console.print("\n[yellow]Останавливаю все модули Kalitka...[/yellow]")
    finally:
        stop_all_combine_processes()
        console.print("[green][OK] Все модули остановлены.[/green]")


def _ask_after_finish(autostart_active: bool, modules: list[str]) -> str:
    if autostart_active:
        warp_tip = (
            "\n\n[yellow]Совет по работе со сторонними VPN:[/yellow] перед включением Happ/другого VPN\n"
            "можно остановить WARP в пункте «WARP (Запуск / Остановка / Перезапуск)» Главного меню,\n"
            "а после отключения VPN — там же снова запустить или перезапустить WARP."
            if "warp" in modules
            else ""
        )
        console.print(Panel(
            f"[bold green]ВСЁ УСПЕШНО НАСТРОЕНО И ЗАПУЩЕНО В ФОНЕ![/bold green]\n"
            f"Активные модули: [cyan]{', '.join(modules)}[/cyan]\n"
            "Программу можно смело закрывать — модули работают прямо сейчас\n"
            "и будут запускаться автоматически после каждой перезагрузки ПК."
            + warp_tip
            + f"\n\n[cyan]Если Kalitka помогла[/cyan] — подпишитесь на канал новостей и обновлений,\n"
              f"это лучшая благодарность: [bold yellow]{CHANNEL_URL}[/bold yellow] ({CHANNEL_HANDLE})",
            border_style="green",
        ))
        exit_label = "Выйти (программа закроется, модули ПРОДОЛЖАТ работать в фоне)"
    else:
        console.print(f"\n[dim]Разовый запуск остановлен — фоновая служба не установлена. Новости: {CHANNEL_URL}[/dim]")
        exit_label = "Выйти (модули сейчас остановлены)"

    return select_menu(
        title="ЧТО ДЕЛАЕМ ДАЛЬШЕ?",
        options=[
            ("exit", exit_label),
            ("home", "Вернуться в стартовое меню"),
            ("settings", "Открыть Настройки"),
        ],
        default_index=0,
        console=console,
        allow_esc=True,
        esc_value="home",
    )


def run_automatic_wizard() -> str:
    console.print("\n" + "=" * 68)
    console.print("[bold cyan]АВТОМАТИЧЕСКАЯ НАСТРОЙКА KALITKA (ПОШАГОВО)[/bold cyan]")
    console.print("=" * 68)

    state = load_state()
    modules = select_modules_menu(state.get("enabled_modules") or ["youtube"])
    state["enabled_modules"] = modules
    save_state(state)

    if _needs_winws2(modules):
        sec = get_security_status()
        if not ensure_sac_allows_execution(sec, strict_auto=True):
            return "home"

    _, svc_run, _ = get_service_status()
    if svc_run:
        stop_and_delete_service()
    if is_any_combine_running():
        stop_all_combine_processes()

    if _needs_winws2(modules) or "warp" in modules:
        if not ensure_no_vpn_conflicts():
            return "home"
        if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
            return "home"
        if not ensure_dns_ready():
            return "home"

    console.print("\n[bold white]Скачивание только выбранных компонентов...[/bold white]")
    bundle = prepare_module_binaries(modules, force=False)

    # 1. YouTube (Zapret 2)
    if "youtube" in modules:
        if bundle is None:
            console.print("[red]Не удалось загрузить zapret-win-bundle для YouTube.[/red]")
            return "home"
        console.print("\n[bold cyan]=== Настройка модуля: YouTube (Zapret 2) ===[/bold cyan]")
        winner = pick_best_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console)
        state = load_state()
        if winner and winner.result.success:
            state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
            state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
            state["selected_mode"] = "catalog"
            state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
            state["custom_udp_args"] = winner.strategy.get("udp_args", [])
            state["custom_raw_args"] = []
            state["last_speed_mbps"] = winner.result.googlevideo_speed_mbps
            save_state(state)
        else:
            console.print("[yellow]Одиночная стратегия не прошла полный тест — пробую оркестратор circular...[/yellow]")
            raw_args, circ_res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
            if circ_res.success or (winner and winner.result.youtube_ok):
                if circ_res.success:
                    state["selected_strategy_id"] = "circular"
                    state["selected_strategy_name"] = "Circular Orchestrator (5 стратегий)"
                    state["custom_tcp_args"], state["custom_udp_args"], state["custom_raw_args"] = [], [], raw_args
                    state["last_speed_mbps"] = circ_res.googlevideo_speed_mbps
                elif winner:
                    state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
                    state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
                    state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
                    state["custom_udp_args"] = winner.strategy.get("udp_args", [])
                    state["custom_raw_args"] = []
                save_state(state)

    # 2. Discord (Zapret 2)
    if "discord" in modules:
        console.print("\n[bold cyan]=== Модуль Discord (Zapret 2) ===[/bold cyan]")
        console.print(
            f"[green][OK][/green] Будет объединён в один процесс winws2.exe со списком {RUNTIME_DOMAINS_DISCORD.name} (TCP + UDP STUN/Media).")

    # 3. Telegram (tg-ws-proxy-rs)
    if "telegram" in modules:
        console.print("\n[bold cyan]=== Настройка модуля: Telegram (tg-ws-proxy-rs) ===[/bold cyan]")
        if "warp" in modules:
            console.print(
                "[cyan]Режим связки:[/cyan] чаты и медиа через локальный прокси (127.0.0.1:1443), а UDP-звонки автоматически пойдут через WARP!")
            console.print(
                "[dim]Совет в Telegram: Настройки → Конфиденциальность → Звонки → Peer-to-Peer → «Никогда».[/dim]")
        else:
            console.print(
                "[dim]Важно: локальный MTProto-прокси (127.0.0.1:1443) ускоряет сообщения и медиа. Без WARP звонки не работают.[/dim]")
        tg_ok, tg_msg = configure_telegram_module(console)
        console.print(f"[{'green' if tg_ok else 'yellow'}]{tg_msg}[/{'green' if tg_ok else 'yellow'}]")

    # 4. Cloudflare WARP (usque + sing-box)
    if "warp" in modules:
        console.print("\n[bold cyan]=== Настройка модуля: Cloudflare WARP (usque + sing-box TUN) ===[/bold cyan]")
        if ensure_warp_registered(bundle, console):
            best_warp = pick_best_warp_profile(console)
            if not best_warp:
                console.print("[red]Не удалось подобрать рабочий SNI для WARP.[/red]")
            state = load_state()
            geosites = ["russia_inside"]
            state["warp_geosites"] = geosites
            save_state(state)

            console.print(
                f"[cyan]В WARP направляются общий список заблокированных в РФ (russia_inside) и ваш файл:[/cyan]\n"
                f"  [bold]{RUNTIME_DOMAINS_WARP}[/bold]\n"
                f"[dim](Расширенные geosite-списки можно изменить в разделе «Настройки» -> «Cloudflare WARP»).[/dim]"
            )
            if "telegram" not in modules:
                console.print(
                    "[cyan]Модуль Telegram не выбран — весь трафик Telegram (чаты, медиа и звонки) автоматически направлен через WARP без настройки прокси![/cyan]")

            _, rs_warnings = download_selected_rulesets(geosites, console=console)
            for w in rs_warnings:
                console.print(f"  [yellow]! {w}[/yellow]")

            cfg_path = write_singbox_config(state, modules)
            sb_ok, sb_msg = validate_singbox_config(cfg_path)
            if sb_ok:
                console.print("[green][OK] Конфигурация sing-box TUN проверена успешно![/green]")
            else:
                console.print(f"[red]Ошибка конфигурации sing-box: {sb_msg}[/red]")

    # Автоматическое создание ярлыков без вопроса, ТОЛЬКО если хотя бы одного ещё нет
    console.print("\n" + "=" * 68)
    console.print(f"[bold green]Выбранные модули настроены: {', '.join(modules)}[/bold green]")
    console.print("=" * 68)

    if not has_all_shortcuts():
        sc_ok, sc_msgs = create_shortcuts()
        for m in sc_msgs:
            console.print(f"  [{'green' if sc_ok else 'yellow'}]{m}[/{'green' if sc_ok else 'yellow'}]")
    else:
        logger.info("Shortcuts already exist, skipping automatic creation.")
        console.print("  [dim]Ярлыки Kalitka уже существуют (пересоздать можно в «Настройки → Ярлыки»).[/dim]")

    act = select_menu(
        title="УСТАНОВИТЬ АВТОЗАПУСК ПОСЛЕ ПЕРЕЗАГРУЗКИ?",
        options=[
            ("autostart", "Да — установить в Планировщик заданий и сразу запустить в фоне (рекомендуется)"),
            ("foreground", "Нет — запустить только сейчас в этом окне"),
            ("settings", "Перейти в Настройки"),
        ],
        default_index=0,
        console=console,
        subtitle="Скрытый режим с правильным порядком старта: winws2 → tg-ws-proxy → usque → sing-box.",
        allow_esc=True,
        esc_value="home",
    )

    if act == "autostart":
        ok, msg = install_combine_autostart(bundle, modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok and "telegram" in modules:
            st = load_state()
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            offer_open_tg_link(link, console, delay_sec=0.0)
        return _ask_after_finish(autostart_active=ok, modules=modules)

    if act == "foreground":
        run_foreground_combine(bundle, modules)
        return _ask_after_finish(autostart_active=False, modules=modules)

    if act == "settings":
        return "settings"

    return "home"


def _apply_warp_sni_change_to_running(modules: list[str]) -> None:
    u_alive, sb_alive, _ = is_warp_running()
    if u_alive or sb_alive or is_autostart_installed():
        if confirm_menu("Перезапустить WARP с новым SNI прямо сейчас?", default=True, console=console):
            if not ensure_no_active_foreign_tun():
                return
            ok, msg = restart_warp_only(modules)
            console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


def run_diagnostics_wizard() -> str:
    while True:
        console.print("\n" + "=" * 68)
        console.print("[bold cyan]ДИАГНОСТИКА KALITKA И СЕТИ[/bold cyan]")
        console.print("=" * 68)

        state = load_state()
        modules = list(state.get("enabled_modules") or ["youtube"])
        running = get_combine_status()
        console.print(f"  Активные модули в конфиге : [cyan]{', '.join(modules)}[/cyan]")
        console.print(
            f"  Автозапуск (Планировщик)  : {'[green]УСТАНОВЛЕН[/green]' if is_autostart_installed() else '[dim]НЕТ[/dim]'}")
        for bname, pids in running.items():
            console.print(f"  Процесс {bname:<16}: " + (
                f"[green]РАБОТАЕТ (PID {pids})[/green]" if pids else "[dim]остановлен[/dim]"))

        sec = get_security_status()
        sac_color = "red" if sec.sac_blocking else ("green" if sec.sac_state == 0 else "yellow")
        console.print(f"  Smart App Control         : [{sac_color}]{sec.sac_label}[/{sac_color}]")

        foreign_tuns = get_active_foreign_tun_adapters()
        if foreign_tuns:
            console.print(f"  [yellow]Активный сторонний VPN TUN: {', '.join(n for n, _ in foreign_tuns)}[/yellow]")

        dns_ok = ensure_dns_ready()
        any_failed = not dns_ok

        if "youtube" in modules and dns_ok:
            console.print("\n[cyan]Проверка YouTube...[/cyan]")
            res = YouTubeDeepTester().run_deep_test()
            if res.success:
                console.print(
                    f"  [green][OK][/green] YouTube: {res.youtube_ms:.0f} мс | googlevideo: {res.googlevideo_speed_mbps:.2f} Мбит/с")
            else:
                console.print(f"  [red][FAIL][/red] YouTube: {res.error}")
                any_failed = True

        if "discord" in modules and dns_ok:
            dc_ok, dc_ms, dc_err = check_discord_reachable()
            console.print(
                f"  [{'green' if dc_ok else 'red'}][{'OK' if dc_ok else 'FAIL'}][/{'green' if dc_ok else 'red'}] Discord API: {dc_ms:.0f} мс {dc_err}")
            if not dc_ok:
                any_failed = True

        if "telegram" in modules:
            port = int(state.get("tg_port") or 1443)
            alive = check_tg_proxy_alive(port)
            link = get_tg_proxy_link(port, str(state.get("tg_secret") or ""))
            console.print(
                f"  [{'green' if alive else 'yellow'}][{'OK' if alive else 'STOP'}][/{'green' if alive else 'yellow'}] Telegram WS proxy 127.0.0.1:{port}")
            if "warp" in modules:
                console.print("  [dim]Звонки Telegram (UDP) автоматически маршрутизируются через WARP.[/dim]")
            if alive:
                offer_open_tg_link(link, console, delay_sec=0.0)
            else:
                any_failed = True
        elif "warp" in modules:
            console.print(
                "  [dim]Telegram (чаты, медиа и звонки) автоматически направлен через WARP без локального прокси.[/dim]")

        if "warp" in modules:
            wport = int(state.get("warp_socks_port") or 1080)
            cur_sni = str(state.get("warp_sni") or "?")
            top3 = list(state.get("warp_top_snis") or [])
            top_txt = ", ".join(str(x.get("sni")) for x in top3) if top3 else "нет"
            tun_txt = "[green]Up[/green]" if is_adapter_up("kalitka-tun") else "[red]Down[/red]"
            console.print(f"  [dim]WARP SNI: {cur_sni} | Топ-3: {top_txt} | Адаптер kalitka-tun:[/dim] {tun_txt}")
            wok, colo, loc, mbps = check_warp_via_socks(wport, measure_speed=True)
            if wok:
                console.print(
                    f"  [green][OK][/green] WARP SOCKS5 (127.0.0.1:{wport}): colo={colo} loc={loc} | {mbps:.2f} Мбит/с")
            else:
                console.print(f"  [red][FAIL][/red] WARP SOCKS5 (127.0.0.1:{wport}) не отвечает.")
                any_failed = True

        opts: list[tuple[str, str]] = [("report", "Собрать обезличенный отчёт (.zip) для разработчика")]
        if "warp" in modules:
            opts.append(("warp_ctrl", "WARP (Запуск / Остановка / Перезапуск)"))
            if state.get("warp_top_snis"):
                opts.append(("switch_sni", "Быстро переключить SNI WARP из сохранённых (топ-3)"))
            opts.append(("repick_warp", "Переподбрать SNI WARP заново (полный замер)"))

        if any_failed:
            opts.extend([
                ("auto", "Запустить автоматическую настройку заново"),
                ("settings", "Открыть Настройки"),
                ("home", "Вернуться в стартовое меню"),
            ])
            nxt = select_menu(
                title="ОБНАРУЖЕНЫ ПРОБЛЕМЫ — КАК ПРОДОЛЖИТЬ?",
                options=opts,
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="home",
            )
        else:
            console.print("\n[bold green][OK] Все активные проверки пройдены![/bold green]")
            opts.extend([
                ("home", "Вернуться в стартовое меню"),
                ("settings", "Открыть Настройки"),
            ])
            nxt = select_menu(
                title="ДЕЙСТВИЕ ПОСЛЕ ДИАГНОСТИКИ",
                options=opts,
                default_index=len(opts) - 2,
                console=console,
                allow_esc=True,
                esc_value="home",
            )

        if nxt == "report":
            handle_create_diagnostic_report()
            pause_enter(console, "Нажмите Enter для возврата...")
            continue
        if nxt == "warp_ctrl":
            handle_warp_control_menu()
            continue
        if nxt == "switch_sni":
            ok, msg = switch_warp_sni_from_top(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                _apply_warp_sni_change_to_running(modules)
            continue
        if nxt == "repick_warp":
            stop_warp_only()
            if ensure_no_vpn_conflicts():
                pick_best_warp_profile(console)
                _apply_warp_sni_change_to_running(modules)
            continue
        return nxt


def _handle_warp_settings_submenu(modules: list[str]) -> None:
    while True:
        state = load_state()
        top3 = list(state.get("warp_top_snis") or [])
        top_str = ", ".join(f"{x.get('sni')} ({x.get('speed_mbps')} Мбит/с)" for x in top3) if top3 else "не сохранён"
        sub = select_menu(
            title="НАСТРОЙКИ CLOUDFLARE WARP",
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
        )
        if sub == "back":
            return
        if sub == "warp_ctrl":
            handle_warp_control_menu()
        elif sub == "switch_sni":
            ok, msg = switch_warp_sni_from_top(console)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
            if ok:
                _apply_warp_sni_change_to_running(modules)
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
                _apply_warp_sni_change_to_running(st["enabled_modules"])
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


def run_settings_menu() -> str:
    """Unified arrow-key Settings menu. Returns 'home' or 'exit'."""
    while True:
        state = load_state()
        modules = list(state.get("enabled_modules") or ["youtube"])
        sec = get_security_status()
        running = get_combine_status()
        active_bins = [k for k, v in running.items() if v]

        sac_color = "red" if sec.sac_blocking else "green"
        status_text = (
            f"Модули: [cyan]{', '.join(modules)}[/cyan] | "
            f"Работают: [green]{', '.join(active_bins) if active_bins else 'нет'}[/green]\n"
            f"Автозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'} | "
            f"Ярлыки: {'[green]Да[/green]' if has_shortcuts() else '[dim]Нет[/dim]'} | "
            f"Smart App Control: [{sac_color}]{sec.sac_label}[/{sac_color}]\n"
            f"Лог: [dim]{MAIN_LOG_FILE}[/dim]"
        )

        ch = select_menu(
            title="НАСТРОЙКИ KALITKA",
            options=[
                ("modules", "Изменить набор модулей (YouTube / Discord / Telegram / WARP)"),
                ("youtube", "Подобрать стратегию YouTube (каталог / blockcheck2 / circular)"),
                ("telegram", "Настроить и запустить Telegram (tg-ws-proxy-rs)"),
                ("warp", "Настройки Cloudflare WARP (Топ-3 SNI / geosite / domains_warp.txt)"),
                ("run", "Запустить все выбранные модули сейчас (в этом окне)"),
                ("autostart", "Установить / перезапустить автозапуск после перезагрузки"),
                ("stop", "Остановить все фоновые процессы Kalitka"),
                ("report", "Собрать обезличенный отчёт (.zip) для разработчика"),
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
                title="МЕТОД ПОДБОРА YOUTUBE",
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
            )
            if sub == "catalog":
                winner = pick_best_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console)
                if winner:
                    state["selected_strategy_id"] = winner.strategy.get("id", "catalog")
                    state["selected_strategy_name"] = winner.strategy.get("name", "catalog")
                    state["custom_tcp_args"] = winner.strategy.get("tcp_args", [])
                    state["custom_udp_args"] = winner.strategy.get("udp_args", [])
                    state["custom_raw_args"] = []
                    state["last_speed_mbps"] = winner.result.googlevideo_speed_mbps
                    save_state(state)
            elif sub == "blockcheck":
                tcp_args, res = run_blockcheck2_for_youtube(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                if tcp_args:
                    state["selected_strategy_id"] = "blockcheck2"
                    state["selected_strategy_name"] = f"blockcheck2: {' '.join(tcp_args)}"
                    state["custom_tcp_args"] = tcp_args
                    state["custom_udp_args"] = ["--payload=quic_initial",
                                                "--lua-desync=fake:blob=fake_default_quic:repeats=6"]
                    state["custom_raw_args"] = []
                    state["last_speed_mbps"] = res.googlevideo_speed_mbps if res else 0.0
                    save_state(state)
            elif sub == "circular":
                raw_args, res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
                state["selected_strategy_id"] = "circular"
                state["selected_strategy_name"] = "Circular Orchestrator (5 стратегий)"
                state["custom_tcp_args"], state["custom_udp_args"], state["custom_raw_args"] = [], [], raw_args
                state["last_speed_mbps"] = res.googlevideo_speed_mbps
                save_state(state)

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
            _handle_warp_settings_submenu(modules)

        elif ch == "run":
            bundle = prepare_module_binaries(modules, force=False)
            run_foreground_combine(bundle, modules)

        elif ch == "autostart":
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

        elif ch == "security":
            sub = select_menu(
                title="ЗАЩИТА WINDOWS",
                options=[
                    ("sac", "Открыть настройки Smart App Control (Безопасность Windows)"),
                    ("excl", f"Добавить {APP_DIR} в исключения Защитника Windows"),
                    ("back", "Назад"),
                ],
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
            )
            if sub == "sac":
                open_smart_app_control_settings()
            elif sub == "excl":
                ok, msg = add_defender_exclusion(APP_DIR)
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

        elif ch == "shortcuts":
            sub = select_menu(
                title="ЯРЛЫКИ ЗАПУСКА",
                options=[
                    ("create", "Создать / обновить ярлыки (Рабочий стол + меню «Пуск»)"),
                    ("remove", "Удалить ярлыки"),
                    ("back", "Назад"),
                ],
                default_index=0,
                console=console,
                allow_esc=True,
                esc_value="back",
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
        modules = list(st.get("enabled_modules") or ["youtube"])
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

        subtitle = (
            f"Модули: [cyan]{', '.join(modules)}[/cyan] | "
            f"Работают: [green]{', '.join(active_bins) if active_bins else 'нет'}[/green] | "
            f"Автозапуск: {'[green]Да[/green]' if is_autostart_installed() else '[dim]Нет[/dim]'}\n"
            f"Канал обновлений и связи: [dim]{CHANNEL_URL}[/dim]"
        )

        mode = select_menu(
            title="ГЛАВНОЕ МЕНЮ",
            options=menu_opts,
            default_index=0,
            console=console,
            subtitle=subtitle,
            allow_esc=False,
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
