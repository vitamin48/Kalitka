from __future__ import annotations

import logging
import time

from config.settings import APP_DIR, load_state
from core.dns_helper import (
    DOH_PROVIDERS,
    detect_active_physical_adapter,
    diagnose_youtube_dns,
    enable_windows_doh,
    heal_network_adapter,
    probe_working_doh_provider,
)
from core.process_guard import (
    check_competitors,
    get_active_foreign_tun_adapters,
    stop_competitors,
    stop_vpn_conflicts,
)
from core.security_check import (
    SecurityStatus,
    add_defender_exclusion,
    get_security_status,
    open_smart_app_control_settings,
)
from core.ui_widgets import confirm_menu, pause_enter
from core.updater import (
    BundlePaths,
    check_and_update_bundle,
    check_and_update_deno,
    check_and_update_singbox,
    check_and_update_tg_proxy,
    check_and_update_usque,
    discover_bundle_paths,
    download_geo_rulesets,
    download_ru_rulesets,
    download_selected_rulesets,
    sync_runtime_configs,
)
from ui.shared import console, needs_winws2

logger = logging.getLogger(__name__)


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

    console.print("[red][!] Сторонний VPN-адаптер всё ещё активен — запуск отменён во избежание конфликта.[/red]")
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

    if diag.is_spoofed or diag.dns_blocked:
        header = (
            "[bold red][!] ОБНАРУЖЕНА ПОДМЕНА DNS (DNS HIJACKING)![/bold red]"
            if diag.is_spoofed
            else "[bold red][!] СИСТЕМНЫЙ DNS БЛОКИРУЕТ ИЛИ НЕ РАЗРЕШАЕТ www.youtube.com![/bold red]"
        )
        console.print(f"\n{header}")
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
                    console.print(f"[green][OK][/green] DNS исправлен через DoH: {', '.join(diag2.system_ips[:2])}")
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


def prepare_module_binaries(enabled_modules: list[str], force: bool = False) -> BundlePaths | None:
    sync_ok, sync_msg = sync_runtime_configs()
    console.print(f"  [{'green' if sync_ok else 'yellow'}]{sync_msg}[/{'green' if sync_ok else 'yellow'}]")

    bundle: BundlePaths | None = discover_bundle_paths()
    if needs_winws2(enabled_modules):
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
        console.print(f"  [{'green' if u_ok else 'red'}]{u_msg}[/{'green' if u_ok else 'red'}]")

    if "warp" in enabled_modules or "geo" in enabled_modules:
        s_ok, s_msg, _ = check_and_update_singbox(force=force, console=console)
        console.print(f"  [{'green' if s_ok else 'red'}]{s_msg}[/{'green' if s_ok else 'red'}]")

    if "geo" in enabled_modules:
        state = load_state()
        geo_mode = str(state.get("geo_mode") or "smart")
        if geo_mode in ("smart", "geo_only"):
            geo_rs, geo_warns = download_geo_rulesets(force=force, console=console)
            if geo_rs:
                console.print("  [green]Списки сервисов с геоблоком актуальны.[/green]")
            for w in geo_warns:
                console.print(f"  [yellow]! {w}[/yellow]")
        if geo_mode == "smart":
            ru_rs, ru_warns = download_ru_rulesets(force=force, console=console)
            if ru_rs:
                console.print("  [green]Списки российских сайтов и сетей актуальны.[/green]")
            for w in ru_warns:
                console.print(f"  [yellow]! {w}[/yellow]")
            rkn_ids = list(state.get("warp_geosites") or ["russia_inside"])
            _, rkn_warns = download_selected_rulesets(rkn_ids, force=force, console=console)
            for w in rkn_warns:
                console.print(f"  [yellow]! {w}[/yellow]")

    return bundle
