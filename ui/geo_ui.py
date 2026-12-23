from __future__ import annotations

import subprocess
from datetime import datetime
from pathlib import Path

from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from bench.geo_picker import run_geo_picker
from config.settings import RULESETS_DIR, RUNTIME_DOMAINS_GEO, load_state, save_state
from core.orchestrator import (
    install_geo_updater_task,
    is_geo_updater_installed,
    is_warp_running,
    remove_geo_updater_task,
    restart_singbox_only,
)
from core.ui_widgets import confirm_menu, pause_enter, select_menu
from core.updater import GEO_RULESETS
from modules.router_singbox import load_geo_outbounds_data, validate_singbox_config, write_singbox_config
from modules.subscription import SUPPORTED_SCHEMES
from ui.preflight import prepare_module_binaries
from ui.shared import console, get_active_modules


def show_geo_warning() -> None:
    console.print(Panel(
        "[bold yellow]ВАЖНО О МОДУЛЕ «ГЕОБЛОК / СВОЯ ПОДПИСКА»[/bold yellow]\n\n"
        "• Через этот маршрут идут списки [bold]itdoginfo[/bold] ([cyan]geoblock.srs[/cyan] + [cyan]google_ai.srs[/cyan]) "
        f"и ваш ручной файл [cyan]{RUNTIME_DOMAINS_GEO.name}[/cyan].\n"
        "• Российские сайты, банки, Госуслуги и остальной интернет [bold]НЕ[/bold] проходят через эту подписку.\n"
        "• Если вы используете [bold]публичную[/bold] бесплатную подписку — помните, что её выходными серверами "
        "управляют неизвестные лица. Используйте на свой страх и риск; для важных аккаунтов лучше завести "
        "отдельный аккаунт или использовать свой VPS.",
        title="[dim]ПРЕДУПРЕЖДЕНИЕ[/dim]",
        border_style="yellow",
    ))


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
        box_title="ГЕОБЛОК",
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


def _print_saved_geo_nodes() -> None:
    data = load_geo_outbounds_data()
    meta = data.get("meta") or []
    if not meta:
        console.print("[yellow]Список отобранных серверов пока пуст.[/yellow]")
        return

    table = Table(title=f"Текущий топ-{len(meta)} серверов Геоблока", show_lines=False)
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
        parts.append(f"{cid}.srs: {'[green]OK[/green]' if ok else '[yellow]нет[/yellow]'}")
    return " | ".join(parts)


def _offer_reload_singbox(modules: list[str]) -> None:
    _, sb_alive, _ = is_warp_running()
    if sb_alive and confirm_menu(
            "Перезапустить sing-box.exe для применения новых серверов/правил (2–5 сек, FakeIP сохранится)?",
            default=True,
            console=console,
    ):
        ok, msg = restart_singbox_only(modules)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        if ok:
            console.print(
                "[dim]Подождите 10–15 сек, пока sing-box (urltest) выберет рабочий узел — статус виден в «Диагностике».[/dim]"
            )


def run_geo_setup_flow(modules: list[str], ask_sources: bool = True) -> bool:
    """Interactive setup & visible 3-stage filter for the 5th module."""
    prepare_module_binaries(["geo"], force=False)
    state = load_state()
    has_sources = bool(str(state.get("geo_sub_url") or "").strip() or (state.get("geo_manual_links") or []))

    if ask_sources or not has_sources:
        if not configure_geo_sources():
            return False

    ok, top, msg = run_geo_picker(console=console, save_on_success=True)
    console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
    if not ok or not top:
        return False

    st = load_state()
    cur_mods = get_active_modules(st)
    changed = False
    for req in ("warp", "geo"):
        if req not in cur_mods:
            cur_mods.append(req)
            changed = True
    if changed:
        st["enabled_modules"] = cur_mods
        save_state(st)

    cfg_path = write_singbox_config(st, cur_mods)
    sb_ok, sb_msg = validate_singbox_config(cfg_path)
    if sb_ok:
        console.print("[green][OK] Конфигурация sing-box с узлами Геоблока проверена успешно![/green]")
        console.print(
            "[dim]После запуска подождите 10–15 сек, пока urltest выберет лучший узел; для браузера может понадобиться перезагрузить вкладку.[/dim]"
        )
    else:
        console.print(f"[red]Ошибка проверки sing-box: {sb_msg}[/red]")
        return False
    return True


def handle_geo_settings_submenu() -> None:
    while True:
        state = load_state()
        modules = get_active_modules(state)
        has_url = bool(str(state.get("geo_sub_url") or "").strip())
        manual_cnt = len(state.get("geo_manual_links") or [])
        last_ts = float(state.get("geo_last_updated") or 0.0)
        last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m %H:%M") if last_ts > 0 else "никогда"
        ok_cnt = int(state.get("geo_last_ok_count") or 0)
        tot_cnt = int(state.get("geo_last_total_count") or 0)
        task_on = is_geo_updater_installed()

        sub = select_menu(
            title="Настройки Геоблока / Своей подписки:",
            options=[
                ("sources", "Задать / изменить ссылку подписки или ручные ключи"),
                ("refresh", "Обновить подписку и прогнать 3-этапный фильтр прямо сейчас"),
                ("show_top", f"Показать текущий топ-{ok_cnt} серверов (без секретов)"),
                ("edit_domains", f"Открыть ручной список {RUNTIME_DOMAINS_GEO.name} в Блокноте и пересобрать sing-box"),
                ("toggle_task", f"Автообновление (каждый час + 0 живых): {'Выключить' if task_on else 'Включить'}"),
                ("back", "Назад в Настройки"),
            ],
            default_index=1 if (has_url or manual_cnt) else 0,
            console=console,
            subtitle=(
                f"Источник: {'URL подписки' if has_url else (f'ручные ({manual_cnt})' if manual_cnt else 'не задан')} | "
                f"Узлов: [cyan]{ok_cnt}/{tot_cnt}[/cyan] | Обновлено: {last_str}\n"
                f"Автосписки itdoginfo: {_geo_rulesets_status_text()} | "
                f"Автообновление: {'[green]Вкл[/green]' if task_on else '[dim]Выкл[/dim]'}"
            ),
            allow_esc=True,
            esc_value="back",
            box_title="ГЕОБЛОК",
        )

        if sub == "back":
            return

        if sub == "sources":
            if configure_geo_sources():
                if confirm_menu("Сразу прогнать 3-этапный отбор серверов?", default=True, console=console):
                    if run_geo_setup_flow(modules, ask_sources=False):
                        _offer_reload_singbox(get_active_modules(load_state()))

        elif sub == "refresh":
            if run_geo_setup_flow(modules, ask_sources=False):
                _offer_reload_singbox(get_active_modules(load_state()))

        elif sub == "show_top":
            _print_saved_geo_nodes()
            pause_enter(console, "Нажмите Enter для возврата...")

        elif sub == "edit_domains":
            try:
                subprocess.Popen(["notepad.exe", str(RUNTIME_DOMAINS_GEO)])
                pause_enter(console,
                            "Отредактируйте файл в Блокноте, сохраните и нажмите Enter для пересборки sing-box...")
                fresh_state = load_state()
                fresh_mods = get_active_modules(fresh_state)
                cfg_path = write_singbox_config(fresh_state, fresh_mods)
                ok, msg = validate_singbox_config(cfg_path)
                console.print(f"[{'green' if ok else 'red'}]sing-box check: {msg}[/{'green' if ok else 'red'}]")
                if ok:
                    _offer_reload_singbox(fresh_mods)
            except Exception as exc:
                console.print(f"[red]Не удалось открыть Блокнот: {exc}[/red]")

        elif sub == "toggle_task":
            if task_on:
                console.print(f"[yellow]{remove_geo_updater_task()}[/yellow]")
            else:
                ok, msg = install_geo_updater_task()
                console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
