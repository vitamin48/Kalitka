from __future__ import annotations

import logging
import time

from rich.panel import Panel

from bench.auto_picker import pick_top_strategies
from bench.circular import test_circular_strategy
from bench.geo_picker import run_geo_picker
from bench.tester import YouTubeDeepTester
from config.settings import (
    COMBO_TUNNEL_MODES,
    RUNTIME_DOMAINS_GEO,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_STRATEGIES_FILE,
    WARP_CONFIG_FILE,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_active_tunnel,
    install_combine_autostart,
    is_any_combine_running,
    is_autostart_installed,
    is_youtube_running,
    start_combine_foreground,
    start_youtube_only,
    stop_all_combine_processes,
    stop_telegram_only,
    stop_warp_only,
    stop_youtube_only,
    update_autostart_scripts_if_installed,
)
from core.security_check import get_security_status
from core.service import get_service_status, stop_and_delete_service
from core.shortcut import create_shortcuts, has_all_shortcuts
from core.ui_widgets import confirm_menu, offer_open_tg_link, select_menu
from core.updater import BundlePaths, discover_bundle_paths, download_selected_rulesets
from modules.router_singbox import validate_singbox_config, write_singbox_config
from modules.telegram import configure_telegram_module, ensure_tg_proxy_running, get_tg_proxy_link
from modules.warp import ensure_warp_registered, pick_best_warp_profile
from ui.geo_ui import ensure_mode_rulesets, run_geo_setup_flow
from ui.preflight import (
    ensure_dns_ready,
    ensure_no_active_foreign_tun,
    ensure_no_competitors,
    ensure_no_vpn_conflicts,
    ensure_sac_allows_execution,
    prepare_module_binaries,
)
from ui.shared import (
    CHANNEL_HANDLE,
    CHANNEL_URL,
    console,
    get_active_modules,
    needs_winws2,
    open_channel,
    save_youtube_strategy_state,
    select_modules_menu,
    serialize_youtube_strategy_entry,
)

logger = logging.getLogger(__name__)


def verify_youtube_with_singbox(bundle: BundlePaths | None, modules: list[str]) -> None:
    """Quick post-start YouTube check alongside kalitka-tun; auto-fallbacks across saved top-3 and restores original on total fail."""
    state = load_state()
    tunnel = get_active_tunnel(state)
    if "youtube" not in modules or tunnel not in ("warp", "geo", *COMBO_TUNNEL_MODES):
        return
    if tunnel == "geo" and str(state.get("geo_mode") or "smart") == "full":
        return

    bundle = bundle or discover_bundle_paths()
    if not is_youtube_running() and bundle is not None:
        start_youtube_only(bundle)

    tunnel_labels = {
        "warp": "WARP",
        "geo": "Подписка",
        "warp_geo": "Связка WARP→Подписка",
        "geo_warp": "Связка Подписка→WARP",
    }
    tunnel_label = tunnel_labels.get(tunnel, tunnel)
    tester = YouTubeDeepTester()
    time.sleep(1.5)
    ok, status, ms, err = tester._check_youtube_page()
    if ok:
        console.print(
            f"[green][OK] Совместная проверка YouTube + {tunnel_label} (TUN): {ms:.0f} мс (HTTP {status}).[/green]")
        return

    console.print(f"[yellow][!] После запуска {tunnel_label} TUN проверка YouTube не прошла: {err}[/yellow]")
    logger.warning("Post-start YouTube+TUN (%s) probe failed: %s", tunnel, err)

    orig_strategy = {
        "id": str(state.get("selected_strategy_id") or ""),
        "name": str(state.get("selected_strategy_name") or ""),
        "mode": str(state.get("selected_mode") or "catalog"),
        "tcp_args": list(state.get("custom_tcp_args") or []),
        "udp_args": list(state.get("custom_udp_args") or []),
        "raw_args": list(state.get("custom_raw_args") or []),
        "speed_mbps": float(state.get("last_speed_mbps") or 0.0),
    }

    cur_id = orig_strategy["id"]
    top3 = list(state.get("youtube_top_strategies") or [])
    alternatives = [entry for entry in top3 if str(entry.get("id") or "") != cur_id]
    if not alternatives:
        console.print(
            "[dim]Запасные стратегии в топ-3 отсутствуют — при необходимости переподберите в «Настройки → Другое».[/dim]")
        return

    for alt in alternatives:
        alt_name = str(alt.get("name") or alt.get("id"))
        console.print(f"[cyan][*] Пробую запасную стратегию YouTube из топ-3: {alt_name}...[/cyan]")
        save_youtube_strategy_state(
            state,
            strategy_id=str(alt.get("id") or "catalog"),
            strategy_name=alt_name,
            tcp_args=alt.get("tcp_args") or [],
            udp_args=alt.get("udp_args") or [],
            raw_args=alt.get("raw_args") or [],
            speed_mbps=float(alt.get("speed_mbps") or 0.0),
            mode="catalog",
        )
        stop_youtube_only()
        s_ok, _ = start_youtube_only(bundle)
        if not s_ok:
            continue
        time.sleep(1.2)
        yt_ok, _, yt_ms, yt_err = tester._check_youtube_page()
        if yt_ok:
            update_autostart_scripts_if_installed(bundle, modules)
            console.print(
                f"[bold green][OK] YouTube заработал рядом с {tunnel_label} TUN на стратегии '{alt_name}' ({yt_ms:.0f} мс)![/bold green]"
            )
            logger.info("Auto-switched YouTube strategy alongside TUN to %s", alt_name)
            return
        console.print(f"  [dim][FAIL] {yt_err}[/dim]")

    # Restore original best strategy so user is not left on the slowest alternative
    if orig_strategy["name"]:
        save_youtube_strategy_state(
            load_state(),
            strategy_id=orig_strategy["id"] or "catalog",
            strategy_name=orig_strategy["name"],
            tcp_args=orig_strategy["tcp_args"],
            udp_args=orig_strategy["udp_args"],
            raw_args=orig_strategy["raw_args"],
            speed_mbps=orig_strategy["speed_mbps"],
            mode=orig_strategy["mode"],
        )
        stop_youtube_only()
        start_youtube_only(bundle)
        update_autostart_scripts_if_installed(bundle, modules)

    console.print(
        f"[yellow][!] Ни одна стратегия из топ-3 не прошла проверку рядом с {tunnel_label} TUN — "
        f"возвращена исходная стратегия '{orig_strategy['name']}'.[/yellow]"
    )


def setup_youtube_module(
        bundle: BundlePaths | None = None,
        is_reinstall: bool = False,
        run_preflight: bool = True,
        allow_skip: bool = False,
) -> tuple[str, BundlePaths | None]:
    """Install or fully reinstall the YouTube (Zapret 2) module."""
    if run_preflight:
        sec = get_security_status()
        if not ensure_sac_allows_execution(sec, strict_auto=True):
            return "home", bundle
        stop_youtube_only()
        if not ensure_no_vpn_conflicts():
            return "home", bundle
        if not ensure_no_competitors(allow_own_winws2=False, interactive_kill=True):
            return "home", bundle
        if not ensure_dns_ready():
            return "home", bundle
        bundle = prepare_module_binaries(["youtube"], force=is_reinstall)
    elif bundle is None:
        bundle = discover_bundle_paths()

    if bundle is None:
        console.print("[red]Не удалось загрузить zapret2 для YouTube.[/red]")
        return "home", None

    console.print("\n[bold cyan]=== Настройка модуля: YouTube (Zapret 2) ===[/bold cyan]")
    top_benchmarks = pick_top_strategies(bundle, RUNTIME_DOMAINS_YOUTUBE, RUNTIME_STRATEGIES_FILE, console, top_n=3)
    winner = top_benchmarks[0] if top_benchmarks else None
    state = load_state()
    yt_configured = False

    if winner and winner.result.success:
        top_entries = [
            serialize_youtube_strategy_entry(
                strategy_id=item.strategy.get("id", "catalog"),
                strategy_name=item.strategy.get("name", "catalog"),
                tcp_args=item.strategy.get("tcp_args", []),
                udp_args=item.strategy.get("udp_args", []),
                raw_args=[],
                speed_mbps=item.result.googlevideo_speed_mbps,
            )
            for item in top_benchmarks
        ]
        save_youtube_strategy_state(
            state,
            strategy_id=winner.strategy.get("id", "catalog"),
            strategy_name=winner.strategy.get("name", "catalog"),
            tcp_args=winner.strategy.get("tcp_args", []),
            udp_args=winner.strategy.get("udp_args", []),
            raw_args=[],
            speed_mbps=winner.result.googlevideo_speed_mbps,
            mode="catalog",
            top_strategies=top_entries,
        )
        yt_configured = True
    else:
        console.print("[yellow]Одиночная стратегия не прошла полный тест — пробую оркестратор circular...[/yellow]")
        raw_args, circ_res = test_circular_strategy(bundle, RUNTIME_DOMAINS_YOUTUBE, console)
        if circ_res.success:
            save_youtube_strategy_state(
                state,
                strategy_id="circular",
                strategy_name="Circular Orchestrator (5 стратегий)",
                tcp_args=[],
                udp_args=[],
                raw_args=raw_args,
                speed_mbps=circ_res.googlevideo_speed_mbps,
                mode="circular",
                top_strategies=[],
            )
            yt_configured = True
        elif winner and winner.result.youtube_ok:
            console.print(
                "[yellow][!] Полный тест видеопотока не прошёл, сохраняю частично рабочую стратегию "
                "(открывает youtube.com).[/yellow]"
            )
            save_youtube_strategy_state(
                state,
                strategy_id=winner.strategy.get("id", "catalog"),
                strategy_name=winner.strategy.get("name", "catalog"),
                tcp_args=winner.strategy.get("tcp_args", []),
                udp_args=winner.strategy.get("udp_args", []),
                raw_args=[],
                mode="catalog",
                top_strategies=[],
            )
            yt_configured = True

    if yt_configured:
        st = load_state()
        cur_mods = get_active_modules(st)
        if "youtube" not in cur_mods:
            cur_mods.append("youtube")
            st["enabled_modules"] = cur_mods
            save_state(st)
        tunnel = get_active_tunnel(st)
        if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
            write_singbox_config(st, cur_mods, tunnel_mode=tunnel)
        if is_autostart_installed():
            update_autostart_scripts_if_installed(bundle, cur_mods)
        return "ok", bundle

    console.print(Panel(
        "[bold yellow]Не удалось автоматически подобрать рабочую стратегию для YouTube.[/bold yellow]\n"
        "Ни одна стратегия из каталога и оркестратор circular не прошли проверку.\n"
        "Попробуйте глубокий анализ [bold]blockcheck2[/bold] в «Настройки → Другое».",
        title="[dim]YOUTUBE[/dim]",
        border_style="yellow",
    ))

    if allow_skip:
        yt_choice = select_menu(
            title="Как поступить с модулем YouTube?",
            options=[
                ("skip_yt", "Продолжить без YouTube (настроить остальные выбранные модули)"),
                ("home", "Отменить"),
            ],
            default_index=0,
            console=console,
            allow_esc=True,
            esc_value="home",
            box_title="YOUTUBE",
        )
        if yt_choice == "skip_yt":
            return "skipped", bundle
        return "home", bundle

    return "failed", bundle


def setup_telegram_module(
        regenerate_secret: bool = False,
        run_preflight: bool = True,
        start_after: bool = False,
        offer_link: bool = False,
) -> bool:
    """Install or fully reinstall (new secret) the Telegram proxy module."""
    if run_preflight:
        prepare_module_binaries(["telegram"], force=regenerate_secret)

    if regenerate_secret:
        stop_telegram_only()
        st = load_state()
        st["tg_secret"] = ""
        st["tg_cf_domains"] = []
        st["tg_use_cf_priority"] = False
        save_state(st)
        console.print("[cyan][*] Сброс настроек Telegram — будет создан новый ключ прокси.[/cyan]")

    console.print("\n[bold cyan]=== Настройка модуля: Telegram (tg-ws-proxy-rs) ===[/bold cyan]")
    state = load_state()
    cur_mods = get_active_modules(state)
    if "warp" in cur_mods or "geo" in cur_mods:
        console.print(
            "[cyan]Режим связки:[/cyan] чаты и медиа через локальный прокси (127.0.0.1:1443), "
            "а звонки идут через WARP или Подписку (в режимах А/Б или в связке)!"
        )
        console.print(
            "[dim]Совет в Telegram: Настройки → Конфиденциальность → Звонки → Peer-to-Peer → «Никогда».[/dim]")
    else:
        console.print(
            "[dim]Важно: локальный MTProto-прокси (127.0.0.1:1443) ускоряет сообщения и медиа. "
            "Для звонков нужен WARP или Подписка (режим А/Б).[/dim]")

    tg_ok, tg_msg = configure_telegram_module(console)
    console.print(f"[{'green' if tg_ok else 'yellow'}]{tg_msg}[/{'green' if tg_ok else 'yellow'}]")
    if not tg_ok:
        return False

    st = load_state()
    cur_mods = get_active_modules(st)
    if "telegram" not in cur_mods:
        cur_mods.append("telegram")
        st["enabled_modules"] = cur_mods
        save_state(st)
    tunnel = get_active_tunnel(st)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(st, cur_mods, tunnel_mode=tunnel)
    if is_autostart_installed():
        update_autostart_scripts_if_installed(discover_bundle_paths(), cur_mods)

    if start_after:
        run_ok, run_msg = ensure_tg_proxy_running(st)
        console.print(f"[{'green' if run_ok else 'red'}]{run_msg}[/{'green' if run_ok else 'red'}]")
        if run_ok and offer_link:
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            offer_open_tg_link(link, console, delay_sec=0.0)
        return run_ok
    return True


def setup_warp_module(
        bundle: BundlePaths | None = None,
        is_reinstall: bool = False,
        run_preflight: bool = True,
        set_active: bool = True,
) -> bool:
    """Install or fully reinstall (delete warp_config.json + re-register, keep domains_warp.txt) WARP."""
    yt_was_running = is_youtube_running()
    if run_preflight:
        stop_warp_only(clear_fakeip_db=True)
        if not ensure_no_vpn_conflicts():
            return False
        # Do NOT treat Kalitka's own running winws2/nfqws2 as a competing DPI tool
        if not ensure_no_competitors(allow_own_winws2=True, interactive_kill=True):
            return False
        if not ensure_dns_ready():
            return False
        bundle = prepare_module_binaries(["warp"], force=is_reinstall)
    elif bundle is None:
        bundle = discover_bundle_paths()

    if is_reinstall:
        stop_warp_only(clear_fakeip_db=True)
        try:
            WARP_CONFIG_FILE.unlink(missing_ok=True)
            console.print("[cyan][*] Старый warp_config.json удалён (список сайтов сохранён).[/cyan]")
        except OSError as exc:
            logger.warning("Failed to remove warp_config.json during reinstall: %s", exc)
        st = load_state()
        st["warp_top_snis"] = []
        st["warp_speed_mbps"] = 0.0
        save_state(st)

    console.print("\n[bold cyan]=== Настройка модуля: Cloudflare WARP ===[/bold cyan]")
    need_temp_stop_yt = yt_was_running and (not WARP_CONFIG_FILE.exists())
    if need_temp_stop_yt:
        stop_youtube_only()
    try:
        reg_ok = ensure_warp_registered(bundle, console)
    finally:
        if need_temp_stop_yt:
            start_youtube_only(bundle or discover_bundle_paths())

    if not reg_ok:
        return False

    best_warp = pick_best_warp_profile(console)
    if not best_warp:
        console.print("[red]Не удалось подобрать рабочий SNI для WARP.[/red]")
        return False

    state = load_state()
    geosites = list(state.get("warp_geosites") or ["russia_inside"])
    if not geosites:
        geosites = ["russia_inside"]
    state["warp_geosites"] = geosites

    cur_mods = get_active_modules(state)
    if "warp" not in cur_mods:
        cur_mods.append("warp")
        state["enabled_modules"] = cur_mods
    if set_active:
        state["active_tunnel"] = "warp"
    save_state(state)

    console.print(
        f"[cyan]В WARP направляются списки заблокированных сайтов и ваш файл:[/cyan]\n"
        f"  [bold]{RUNTIME_DOMAINS_WARP}[/bold]\n"
        f"[dim](Расширенные списки можно изменить в разделе «Настройки → Другое».)[/dim]"
    )
    if "telegram" not in cur_mods:
        console.print(
            "[cyan]Модуль Telegram не выбран — весь трафик Telegram (чаты, медиа и звонки) направлен через WARP![/cyan]")

    _, rs_warnings = download_selected_rulesets(geosites, console=console)
    for w in rs_warnings:
        console.print(f"  [yellow]! {w}[/yellow]")

    target_tunnel = get_active_tunnel(state)
    if target_tunnel not in ("warp", *COMBO_TUNNEL_MODES):
        target_tunnel = "warp"
    cfg_path = write_singbox_config(state, cur_mods, tunnel_mode=target_tunnel)
    sb_ok, sb_msg = validate_singbox_config(cfg_path)
    if sb_ok:
        console.print("[green][OK] Конфигурация WARP проверена успешно![/green]")
        if is_autostart_installed():
            update_autostart_scripts_if_installed(bundle or discover_bundle_paths(), cur_mods)
        return True

    console.print(f"[red]Ошибка конфигурации sing-box: {sb_msg}[/red]")
    return False


def setup_geo_module(run_preflight: bool = True, set_active: bool = True) -> bool:
    """Install or fully reinstall Subscription (standalone or used in combo with WARP)."""
    if run_preflight:
        stop_warp_only(clear_fakeip_db=True)
        if not ensure_no_vpn_conflicts():
            return False
        if not ensure_dns_ready():
            return False

    state = load_state()
    modules = get_active_modules(state)
    if "geo" not in modules:
        modules.append("geo")
        state["enabled_modules"] = modules
        save_state(state)

    console.print("\n[bold cyan]=== Настройка модуля: Подписка (добавить свою конфигурацию) ===[/bold cyan]")
    console.print(f"[dim]Ручной список доменов для геоблока (сохраняется): {RUNTIME_DOMAINS_GEO}[/dim]")
    is_combo = get_active_tunnel(state) in COMBO_TUNNEL_MODES
    geo_ok = run_geo_setup_flow(modules, ask_sources=True, ask_mode=(not is_combo))
    if geo_ok:
        st = load_state()
        if set_active:
            st["active_tunnel"] = "geo"
            save_state(st)
        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), get_active_modules(st))
    return geo_ok


def run_foreground_combine(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    tunnel = get_active_tunnel(load_state())
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES) or needs_winws2(enabled_modules):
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


def ask_after_finish(autostart_active: bool, modules: list[str]) -> str:
    tunnel = get_active_tunnel(load_state())
    if autostart_active:
        tunnel_tip = (
            "\n\n[yellow]Совет по работе со сторонними VPN:[/yellow] перед включением стороннего VPN\n"
            "остановите WARP, Подписку или связку в разделе «Управление сервисами»,\n"
            "а после отключения VPN — там же включите обратно."
            if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES)
            else ""
        )
        geo_tip = (
            "\n[cyan]Автообновление Подписки:[/cyan] проверка серверов каждые 5 мин "
            "и обновление топ-15 раз в час."
            if "geo" in modules
            else ""
        )
        console.print(Panel(
            f"[bold green]ВСЁ УСПЕШНО НАСТРОЕНО И ЗАПУЩЕНО В ФОНЕ![/bold green]\n"
            f"Настроенные модули: [cyan]{', '.join(modules)}[/cyan]\n"
            "Программу можно смело закрывать — модули работают прямо сейчас\n"
            "и будут запускаться автоматически после каждой перезагрузки ПК."
            + tunnel_tip
            + geo_tip
            + f"\n\n[cyan]Если Kalitka помогла[/cyan] — подпишитесь на канал новостей и обновлений,\n"
              f"это лучшая благодарность: [bold yellow]{CHANNEL_URL}[/bold yellow] ({CHANNEL_HANDLE})",
            border_style="green",
        ))
        exit_label = "Выйти (программа закроется, модули ПРОДОЛЖАТ работать в фоне)"
    else:
        console.print(f"\n[dim]Разовый запуск остановлен — фоновая служба не установлена. Новости: {CHANNEL_URL}[/dim]")
        exit_label = "Выйти (модули сейчас остановлены)"

    while True:
        choice = select_menu(
            title="Что делаем дальше?",
            options=[
                ("home", "Перейти в Главное меню"),
                ("exit", exit_label),
                ("open_channel", f"Открыть Telegram-канал {CHANNEL_HANDLE} (новости и обновления)"),
            ],
            default_index=1 if autostart_active else 0,
            console=console,
            allow_esc=True,
            esc_value="home",
            box_title="МЕНЮ",
        )
        if choice == "open_channel":
            open_channel(direct=False)
            continue
        return choice


def run_first_run_wizard() -> str:
    """First-launch flow: straight to module selection with no extra settings menus."""
    console.print("\n" + "=" * 68)
    console.print("[bold cyan]ПЕРВЫЙ ЗАПУСК KALITKA — ВЫБОР МОДУЛЕЙ[/bold cyan]")
    console.print("=" * 68)

    state = load_state()
    modules = select_modules_menu(get_active_modules(state))
    if not modules:
        return "exit"

    state["enabled_modules"] = modules
    save_state(state)

    if needs_winws2(modules):
        sec = get_security_status()
        if not ensure_sac_allows_execution(sec, strict_auto=True):
            return "home"

    _, svc_run, _ = get_service_status()
    if svc_run:
        stop_and_delete_service()
    if is_any_combine_running():
        stop_all_combine_processes()

    if needs_winws2(modules) or "warp" in modules or "geo" in modules:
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
        yt_status, bundle = setup_youtube_module(
            bundle=bundle,
            is_reinstall=False,
            run_preflight=False,
            allow_skip=len(modules) > 1,
        )
        if yt_status == "skipped":
            modules = [m for m in modules if m != "youtube"]
            st = load_state()
            st["enabled_modules"] = modules
            save_state(st)
            console.print("[yellow]Модуль YouTube пропущен в этой настройке.[/yellow]")
        elif yt_status != "ok":
            return "home"

    # 2. Telegram (tg-ws-proxy-rs)
    if "telegram" in modules:
        setup_telegram_module(regenerate_secret=False, run_preflight=False, start_after=False, offer_link=False)

    # 3. Cloudflare WARP
    warp_ready = False
    if "warp" in modules:
        warp_ready = setup_warp_module(bundle=bundle, is_reinstall=False, run_preflight=False, set_active=False)

    # 4. Subscription
    geo_ready = False
    if "geo" in modules:
        geo_ready = setup_geo_module(run_preflight=False, set_active=False)
        if not geo_ready:
            console.print(
                "[yellow][!] Модуль «Подписка» пока не настроен (можно настроить позже в «Управление сервисами → Подписка»).[/yellow]"
            )

    # Choose active tunnel / combo mode if both WARP and Subscription were set up
    st = load_state()
    if warp_ready and geo_ready:
        chosen_tunnel = select_menu(
            title="Настроены и WARP, и Подписка. Какой режим запустить по умолчанию?",
            options=[
                ("warp_geo", "Связка: WARP → Подписка (AI через Подписку, всегда режим Б) — рекомендуется"),
                ("geo_warp", "Связка: Подписка → WARP (AI через Подписку, всегда режим Б)"),
                ("geo", "Только Подписка (выбранный вами режим А/Б/В)"),
                ("warp", "Только Cloudflare WARP"),
            ],
            default_index=0,
            console=console,
            subtitle="В связке переключение при сбое идёт автоматически. Режим можно сменить в любой момент.",
            allow_esc=False,
            box_title="ВЫБОР",
        )
        if chosen_tunnel in COMBO_TUNNEL_MODES:
            ensure_mode_rulesets("smart", force=False)
            if not bool(st.get("geo_last_checked_ai", False)):
                console.print(
                    "[yellow][!] Ранее серверы отбирались БЕЗ проверки AI Studio и капчи Gemini.[/yellow]"
                )
                if confirm_menu(
                        "Перепрогнать отбор серверов с проверкой AI/геоблока прямо сейчас?",
                        default=True,
                        console=console,
                ):
                    ok, _, msg = run_geo_picker(console=console, save_on_success=True, check_geoblock=True)
                    console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
                    st = load_state()
        st["active_tunnel"] = chosen_tunnel
        save_state(st)
    elif geo_ready:
        st["active_tunnel"] = "geo"
        save_state(st)
    elif warp_ready:
        st["active_tunnel"] = "warp"
        save_state(st)

    console.print("\n" + "=" * 68)
    console.print(f"[bold green]Выбранные модули настроены: {', '.join(modules)}[/bold green]")
    console.print("=" * 68)

    if not has_all_shortcuts():
        sc_ok, sc_msgs = create_shortcuts()
        for m in sc_msgs:
            console.print(f"  [{'green' if sc_ok else 'yellow'}]{m}[/{'green' if sc_ok else 'yellow'}]")
    else:
        logger.info("Shortcuts already exist, skipping automatic creation.")

    act = select_menu(
        title="Установить автозапуск после перезагрузки?",
        options=[
            ("autostart", "Да — установить автозапуск и сразу запустить в фоне (рекомендуется)"),
            ("foreground", "Нет — запустить только сейчас в этом окне"),
            ("home", "Перейти в Главное меню"),
        ],
        default_index=0,
        console=console,
        subtitle="Скрытый режим с правильным порядком запуска.",
        allow_esc=True,
        esc_value="home",
        box_title="МЕНЮ",
    )

    if act == "autostart":
        ok, msg = install_combine_autostart(bundle, modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            verify_youtube_with_singbox(bundle, modules)
        if ok and "telegram" in modules:
            st = load_state()
            link = get_tg_proxy_link(int(st.get("tg_port") or 1443), str(st.get("tg_secret") or ""))
            offer_open_tg_link(link, console, delay_sec=0.0)
        return ask_after_finish(autostart_active=ok, modules=modules)

    if act == "foreground":
        run_foreground_combine(bundle, modules)
        return ask_after_finish(autostart_active=False, modules=modules)

    return "home"


# Backward-compatibility alias
run_automatic_wizard = run_first_run_wizard
