from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from bench.geo_picker import run_geo_picker
from config.settings import (
    COMBO_TUNNEL_MODES,
    GEO_OUTBOUNDS_FILE,
    RULESETS_DIR,
    RUNTIME_DOMAINS_GEO,
    load_state,
    save_state,
)
from core.orchestrator import (
    get_active_tunnel,
    install_geo_updater_task,
    is_autostart_installed,
    is_geo_running,
    is_geo_updater_installed,
    is_warp_running,
    remove_geo_updater_task,
    restart_geo_only,
    restart_singbox_only,
    update_autostart_scripts_if_installed,
)
from core.platform_utils import edit_text_file
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import (
    GEO_RULESETS,
    discover_bundle_paths,
    download_geo_rulesets,
    download_ru_rulesets,
    download_selected_rulesets,
)
from modules.router_singbox import load_geo_outbounds_data, validate_singbox_config, write_singbox_config
from modules.subscription import SUPPORTED_SCHEMES
from ui.preflight import prepare_module_binaries
from ui.shared import (
    GEO_MODE_LABELS,
    GEO_MODE_SHORT,
    console,
    geo_mode_needs_ai_check,
    get_active_modules,
)


def show_geo_warning() -> None:
    console.print(Panel(
        "[bold yellow]ВАЖНО О МОДУЛЕ «ПОДПИСКА (ДОБАВИТЬ СВОЮ КОНФИГУРАЦИЮ)»[/bold yellow]\n\n"
        "• Подписка может работать [bold]отдельно от WARP[/bold] (режимы А / Б / В) "
        "или в [bold]связке с WARP[/bold] с автопереключением (всегда режим Б).\n"
        "• Если вы используете [bold]публичную[/bold] бесплатную подписку — её выходными серверами "
        "управляют неизвестные лица. Для важных аккаунтов лучше выбирать режим «В. Только геоблок» "
        "или использовать свой VPS.",
        title="[dim]ПРЕДУПРЕЖДЕНИЕ[/dim]",
        border_style="yellow",
    ))


def select_geo_mode_menu(current: str | None = None, allow_cancel: bool = True) -> str | None:
    """Ask user to pick one of 3 subscription routing modes (A / B / C)."""
    cur_mode = current if current in ("full", "smart", "geo_only") else "smart"
    default_idx = ("full", "smart", "geo_only").index(cur_mode)

    options: list[tuple[str, str]] = [
        ("full", GEO_MODE_LABELS["full"]),
        ("smart", GEO_MODE_LABELS["smart"]),
        ("geo_only", GEO_MODE_LABELS["geo_only"]),
    ]
    if allow_cancel:
        options.append(("cancel", "Отмена"))

    picked = select_menu(
        title="Выберите режим работы Подписки:",
        options=options,
        default_index=default_idx,
        console=console,
        subtitle="Применяется в режиме «Только Подписка». В связке с WARP всегда используется вариант Б.",
        allow_esc=allow_cancel,
        esc_value="cancel" if allow_cancel else None,
        box_title="РЕЖИМ ПОДПИСКИ",
    )
    if picked == "cancel":
        return None
    return picked


def ensure_mode_rulesets(geo_mode: str, force: bool = False) -> None:
    """Download rule-sets required by the chosen subscription routing mode."""
    if geo_mode in ("smart", "geo_only"):
        geo_rs, geo_warns = download_geo_rulesets(force=force, console=console)
        if geo_rs:
            console.print("  [green]Списки сервисов с геоблоком загружены.[/green]")
        for w in geo_warns:
            console.print(f"  [yellow]! {w}[/yellow]")

    if geo_mode == "smart":
        ru_rs, ru_warns = download_ru_rulesets(force=force, console=console)
        if ru_rs:
            console.print("  [green]Списки российских сайтов и сетей загружены.[/green]")
        for w in ru_warns:
            console.print(f"  [yellow]! {w}[/yellow]")

        state = load_state()
        rkn_ids = list(state.get("warp_geosites") or ["russia_inside"])
        if not rkn_ids:
            rkn_ids = ["russia_inside"]
        rkn_rs, rkn_warns = download_selected_rulesets(rkn_ids, force=force, console=console)
        if rkn_rs:
            console.print("  [green]Списки заблокированных в РФ ресурсов загружены.[/green]")
        for w in rkn_warns:
            console.print(f"  [yellow]! {w}[/yellow]")


def configure_geo_sources() -> bool:
    """Prompt user for subscription URL, manual proxy URI(s), or path to a local txt file."""
    state = load_state()
    cur_url = str(state.get("geo_sub_url") or "").strip()
    cur_manual = list(state.get("geo_manual_links") or [])

    show_geo_warning()

    if cur_url or cur_manual:
        url_label = (cur_url[:48] + "...") if len(cur_url) > 48 else (cur_url or "нет")
        console.print(f"[dim]Текущий URL: {url_label} | Ручных ключей: {len(cur_manual)}[/dim]")

    sub_choice = select_menu(
        title="Выберите способ задания серверов:",
        options=[
            ("url", "Ввести ссылку на подписку (http:// или https://)"),
            ("manual", "Вставить ключ(и) вручную (vless://, trojan://, ss://, vmess://, hy2://, tuic://)"),
            ("file", "Указать путь к локальному текстовому файлу со списком ключей"),
            *([("keep", "Оставить текущие источники без изменений")] if (cur_url or cur_manual) else []),
            ("cancel", "Отмена"),
        ],
        default_index=0,
        console=console,
        allow_esc=True,
        esc_value="cancel",
        box_title="ПОДПИСКА",
    )

    if sub_choice == "cancel":
        return False
    if sub_choice == "keep":
        return True

    if sub_choice == "url":
        raw_url = Prompt.ask("Вставьте URL подписки (или пусто для отмены)", default="").strip()
        if not raw_url:
            return False
        if not raw_url.lower().startswith(("http://", "https://")):
            console.print("[red]URL должен начинаться с http:// или https://[/red]")
            return False
        state["geo_sub_url"] = raw_url
        state["geo_manual_links"] = []
        save_state(state)
        console.print("[green][OK] Ссылка подписки сохранена.[/green]")
        return True

    if sub_choice == "manual":
        console.print("[cyan]Вставляйте ссылки по одной. Пустая строка — завершить ввод:[/cyan]")
        links: list[str] = []
        while True:
            ln = Prompt.ask(f"  Ключ #{len(links) + 1}", default="").strip()
            if not ln:
                break
            if ln.lower().startswith(SUPPORTED_SCHEMES):
                links.append(ln)
            else:
                console.print(f"  [yellow]Пропущено: поддерживаются {', '.join(SUPPORTED_SCHEMES)}[/yellow]")
        if not links:
            console.print("[yellow]Не введено ни одного поддерживаемого ключа.[/yellow]")
            return False
        state["geo_sub_url"] = ""
        state["geo_manual_links"] = links
        save_state(state)
        console.print(f"[green][OK] Сохранено ручных ключей: {len(links)}.[/green]")
        return True

    if sub_choice == "file":
        raw_path = Prompt.ask("Путь к .txt файлу со ссылками", default="").strip().strip('"')
        if not raw_path:
            return False
        p = Path(raw_path)
        if not p.exists() or not p.is_file():
            console.print(f"[red]Файл не найден: {p}[/red]")
            return False
        lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                 if ln.strip().lower().startswith(SUPPORTED_SCHEMES)]
        if not lines:
            console.print("[yellow]В файле не найдено поддерживаемых ссылок.[/yellow]")
            return False
        state["geo_sub_url"] = ""
        state["geo_manual_links"] = lines
        save_state(state)
        console.print(f"[green][OK] Импортировано ссылок из файла: {len(lines)}.[/green]")
        return True

    return False


def print_saved_geo_nodes() -> None:
    data = load_geo_outbounds_data()
    meta = data.get("meta") or []
    if not meta:
        console.print("[yellow]Список отобранных серверов пока пуст.[/yellow]")
        return

    table = Table(title=f"Текущий топ-{len(meta)} серверов Подписки", show_lines=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("Протокол", style="cyan")
    table.add_column("Страна", justify="center")
    table.add_column("Пинг", justify="right")
    table.add_column("Скорость", justify="right")
    table.add_column("Имя узла")
    for idx, item in enumerate(meta, start=1):
        table.add_row(
            str(idx),
            str(item.get("protocol", "")).upper(),
            str(item.get("country", "")),
            f"{item.get('ping_ms', 0):.0f} мс",
            f"{item.get('speed_mbps', 0):.2f} Мбит/с",
            str(item.get("name", "")),
        )
    console.print(table)


def _geo_rulesets_status_text() -> str:
    parts = []
    for cid, _ in GEO_RULESETS:
        p = RULESETS_DIR / f"{cid}.srs"
        ok = p.exists() and p.stat().st_size > 32
        parts.append(f"{cid}: {'[green]OK[/green]' if ok else '[yellow]нет[/yellow]'}")
    return " | ".join(parts)


def offer_reload_singbox(modules: list[str], tunnel_mode: str | None = None) -> None:
    _, sb_alive, _ = is_warp_running()
    if sb_alive and confirm_menu(
            "Перезапустить sing-box для применения новых серверов/правил (2–5 сек, FakeIP сохранится)?",
            default=True,
            console=console,
    ):
        mode = tunnel_mode or get_active_tunnel(load_state())
        ok, msg = restart_singbox_only(modules, tunnel_mode=mode)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok and mode in ("geo", *COMBO_TUNNEL_MODES):
            console.print(
                "[dim]Подождите 10–15 сек, пока sing-box выберет лучший сервер — статус виден в «Диагностика, логи».[/dim]"
            )


def run_geo_setup_flow(modules: list[str], ask_sources: bool = True, ask_mode: bool = False) -> bool:
    """Interactive setup & server selection for the Subscription module."""
    prepare_module_binaries(["geo"], force=False)
    state = load_state()
    active_tunnel = get_active_tunnel(state)
    is_combo = active_tunnel in COMBO_TUNNEL_MODES

    if ask_mode:
        chosen_mode = select_geo_mode_menu(str(state.get("geo_mode") or "smart"), allow_cancel=True)
        if chosen_mode is None:
            return False
        state["geo_mode"] = chosen_mode
        save_state(state)
    else:
        chosen_mode = "smart" if is_combo else str(state.get("geo_mode") or "smart")

    ensure_mode_rulesets("smart" if is_combo else chosen_mode, force=False)

    has_sources = bool(str(state.get("geo_sub_url") or "").strip() or (state.get("geo_manual_links") or []))
    if ask_sources or not has_sources:
        if not configure_geo_sources():
            return False

    check_ai = True if is_combo else geo_mode_needs_ai_check(chosen_mode)
    ok, top, msg = run_geo_picker(console=console, save_on_success=True, check_geoblock=check_ai)
    console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
    if not ok or not top:
        return False

    st = load_state()
    cur_mods = get_active_modules(st)
    if "geo" not in cur_mods:
        cur_mods.append("geo")
    st["enabled_modules"] = cur_mods
    if not is_combo:
        st["geo_mode"] = chosen_mode
    save_state(st)

    target_tunnel = active_tunnel if is_combo else "geo"
    cfg_path = write_singbox_config(st, cur_mods, tunnel_mode=target_tunnel)
    sb_ok, sb_msg = validate_singbox_config(cfg_path)
    if sb_ok:
        console.print("[green][OK] Конфигурация sing-box для Подписки проверена успешно![/green]")
        effective_mode = "smart" if is_combo else chosen_mode
        console.print(
            f"[dim]Режим: {GEO_MODE_SHORT.get(effective_mode, effective_mode)}. После запуска подождите 10–15 сек.[/dim]"
        )
    else:
        console.print(f"[red]Ошибка проверки sing-box: {sb_msg}[/red]")
        return False
    return True


def switch_geo_mode_flow() -> bool:
    """Switch Subscription mode between A (full), B (smart), and C (geo_only)."""
    state = load_state()
    active_tunnel = get_active_tunnel(state)
    if active_tunnel in COMBO_TUNNEL_MODES:
        console.print(
            "[yellow][!] Сейчас активна связка WARP + Подписка — в связке всегда используется "
            "вариант Б (Умная маршрутизация).[/yellow]\n"
            "[dim]Выбор А/Б/В доступен только в режиме «Только Подписка». "
            "Переключить режим туннеля можно в «Управление сервисами → Связка (WARP + Подписка)» "
            "или в «Настройки → Режим туннеля / Связка».[/dim]"
        )
        return False

    cur_mode = str(state.get("geo_mode") or "smart")
    new_mode = select_geo_mode_menu(cur_mode, allow_cancel=True)
    if new_mode is None or new_mode == cur_mode:
        return False

    state["geo_mode"] = new_mode
    save_state(state)
    console.print(f"[green][OK] Выбран режим: {GEO_MODE_LABELS.get(new_mode, new_mode)}[/green]")

    ensure_mode_rulesets(new_mode, force=False)

    need_ai = geo_mode_needs_ai_check(new_mode)
    already_checked_ai = bool(state.get("geo_last_checked_ai", False))
    has_sources = bool(str(state.get("geo_sub_url") or "").strip() or (state.get("geo_manual_links") or []))
    if need_ai and not already_checked_ai and has_sources:
        console.print(
            "[yellow][!] Ранее серверы отбирались БЕЗ проверки геоблока AI Studio и капчи Gemini.[/yellow]"
        )
        if confirm_menu("Перепрогнать отбор серверов с проверкой AI/геоблока прямо сейчас?", default=True,
                        console=console):
            ok, top, msg = run_geo_picker(console=console, save_on_success=True, check_geoblock=True)
            console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")

    fresh = load_state()
    mods = get_active_modules(fresh)
    if GEO_OUTBOUNDS_FILE.exists():
        cfg_path = write_singbox_config(fresh, mods, tunnel_mode="geo")
        sb_ok, sb_msg = validate_singbox_config(cfg_path)
        if not sb_ok:
            console.print(f"[red]Ошибка проверки sing-box: {sb_msg}[/red]")
            return False

        if is_autostart_installed():
            update_autostart_scripts_if_installed(discover_bundle_paths(), mods)

        if is_geo_running(fresh):
            r_ok, r_msg = restart_geo_only(mods)
            console.print(f"[{'green' if r_ok else 'red'}]{r_msg}[/{'green' if r_ok else 'red'}]")
        else:
            console.print("[dim]Новый режим сохранён и применится при следующем включении Подписки.[/dim]")
    return True


def handle_geo_settings_submenu() -> None:
    while True:
        state = load_state()
        modules = get_active_modules(state)
        active_tunnel = get_active_tunnel(state)
        is_combo = active_tunnel in COMBO_TUNNEL_MODES
        cur_mode = "smart" if is_combo else str(state.get("geo_mode") or "smart")
        has_url = bool(str(state.get("geo_sub_url") or "").strip())
        manual_cnt = len(state.get("geo_manual_links") or [])
        last_ts = float(state.get("geo_last_updated") or 0.0)
        last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m %H:%M") if last_ts > 0 else "никогда"
        ok_cnt = int(state.get("geo_last_ok_count") or 0)
        tot_cnt = int(state.get("geo_last_total_count") or 0)
        task_on = is_geo_updater_installed()

        sub = select_menu(
            title="Настройки Подписки:",
            options=[
                ("mode", f"Переключить режим (сейчас: {GEO_MODE_SHORT.get(cur_mode, cur_mode)})"),
                ("sources", "Задать / изменить ссылку подписки или ручные ключи"),
                ("refresh", "Обновить подписку и переотобрать серверы прямо сейчас"),
                ("show_top", f"Показать текущий топ-{ok_cnt} серверов (без секретов)"),
                ("edit_domains", f"Открыть ручной список {RUNTIME_DOMAINS_GEO.name}"),
                ("toggle_task", f"Автообновление (каждый час + 0 живых): {'Выключить' if task_on else 'Включить'}"),
                ("back", "Назад"),
            ],
            default_index=0,
            console=console,
            subtitle=(
                f"Источник: {'URL подписки' if has_url else (f'ручные ({manual_cnt})' if manual_cnt else 'не задан')} | "
                f"Узлов: [cyan]{ok_cnt}/{tot_cnt}[/cyan] | Обновлено: {last_str}\n"
                f"Списки геоблока: {_geo_rulesets_status_text()} | "
                f"Автообновление: {'[green]Вкл[/green]' if task_on else '[dim]Выкл[/dim]'}"
            ),
            allow_esc=True,
            esc_value="back",
            box_title="ПОДПИСКА",
        )

        if sub == "back":
            return

        if sub == "mode":
            switch_geo_mode_flow()

        elif sub == "sources":
            if configure_geo_sources():
                if confirm_menu("Сразу прогнать отбор серверов?", default=True, console=console):
                    if run_geo_setup_flow(modules, ask_sources=False, ask_mode=False):
                        offer_reload_singbox(
                            get_active_modules(load_state()),
                            tunnel_mode=active_tunnel if is_combo else "geo",
                        )

        elif sub == "refresh":
            if run_geo_setup_flow(modules, ask_sources=False, ask_mode=False):
                offer_reload_singbox(
                    get_active_modules(load_state()),
                    tunnel_mode=active_tunnel if is_combo else "geo",
                )

        elif sub == "show_top":
            print_saved_geo_nodes()
            pause_enter(console, "Нажмите Enter для возврата...")

        elif sub == "edit_domains":
            if edit_text_file(RUNTIME_DOMAINS_GEO, console):
                fresh_state = load_state()
                fresh_mods = get_active_modules(fresh_state)
                fresh_tunnel = get_active_tunnel(fresh_state)
                if GEO_OUTBOUNDS_FILE.exists():
                    target = fresh_tunnel if fresh_tunnel in COMBO_TUNNEL_MODES else "geo"
                    cfg_path = write_singbox_config(fresh_state, fresh_mods, tunnel_mode=target)
                    ok, msg = validate_singbox_config(cfg_path)
                    console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                    if ok and is_geo_running(fresh_state):
                        offer_reload_singbox(fresh_mods, tunnel_mode=target)

        elif sub == "toggle_task":
            if task_on:
                console.print(f"[yellow]{remove_geo_updater_task()}[/yellow]")
            else:
                ok, msg = install_geo_updater_task()
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
