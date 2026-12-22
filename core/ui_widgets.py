from __future__ import annotations

import logging
import os
import subprocess
import sys
from typing import Sequence

from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

logger = logging.getLogger(__name__)


def _flush_msvcrt() -> None:
    try:
        import msvcrt

        while msvcrt.kbhit():
            msvcrt.getwch()
    except Exception:
        pass


def _append_markup_line(body: Text, text: str, base_style: str = "dim") -> None:
    try:
        body.append_text(Text.from_markup(text + "\n", style=base_style))
    except Exception:
        body.append(text + "\n", style=base_style)


def select_menu(
        title: str,
        options: Sequence[tuple[str, str]],
        default_index: int = 0,
        console: Console | None = None,
        subtitle: str = "",
        allow_esc: bool = True,
        esc_value: str | None = None,
        box_title: str = "МЕНЮ",
) -> str:
    """Single-choice arrow-key menu using msvcrt + rich.live (question/title rendered INSIDE panel)."""
    con = console or Console()
    if not options:
        raise ValueError("select_menu requires at least one option")

    cursor = max(0, min(default_index, len(options) - 1))

    if sys.platform != "win32" or not sys.stdin.isatty():
        return _fallback_select(title, options, cursor, con, subtitle)

    try:
        import msvcrt
    except ImportError:
        return _fallback_select(title, options, cursor, con, subtitle)

    def _render() -> Panel:
        body = Text()
        if title:
            body.append(title + "\n", style="bold white")
        if subtitle:
            _append_markup_line(body, subtitle, base_style="dim")
        if title or subtitle:
            body.append("\n")

        for idx, (_, label) in enumerate(options):
            is_cur = idx == cursor
            if is_cur:
                body.append("> ", style="bold cyan")
                body.append(f"{label}\n", style="bold cyan")
            else:
                body.append("  ")
                body.append(f"{label}\n", style="white")

        body.append("\n")
        body.append("↑/↓", style="bold yellow")
        body.append(" выбор  •  ", style="dim")
        body.append("Enter", style="bold yellow")
        body.append(" подтвердить", style="dim")
        if allow_esc and esc_value is not None:
            body.append("  •  ", style="dim")
            body.append("Esc", style="bold yellow")
            body.append(" назад", style="dim")

        panel_border_title = f"[dim]{box_title}[/dim]" if box_title else None
        return Panel(body, title=panel_border_title, border_style="cyan", padding=(1, 2))

    _flush_msvcrt()
    chosen_id: str | None = None
    chosen_label = ""

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                ext = msvcrt.getwch()
                if ext == "H":
                    cursor = (cursor - 1) % len(options)
                elif ext == "P":
                    cursor = (cursor + 1) % len(options)
            elif ch in ("\r", "\n"):
                chosen_id, chosen_label = options[cursor]
                break
            elif ch.isdigit() and 1 <= int(ch) <= min(9, len(options)):
                cursor = int(ch) - 1
                chosen_id, chosen_label = options[cursor]
                break
            elif ch == "0":
                for opt_id, opt_label in options:
                    if opt_id in ("0", "exit", "back", "home"):
                        chosen_id, chosen_label = opt_id, opt_label
                        break
                if chosen_id is not None:
                    break
            elif ch == "\x1b" and allow_esc and esc_value is not None:
                chosen_id = esc_value
                chosen_label = "Назад"
                break
            elif ch == "\x03":
                raise KeyboardInterrupt

            live.update(_render(), refresh=True)

    con.print(f"[dim]{escape(title)}:[/dim] [bold cyan]{escape(chosen_label)}[/bold cyan]")
    return chosen_id if chosen_id is not None else options[cursor][0]


def _fallback_select(
        title: str,
        options: Sequence[tuple[str, str]],
        default_index: int,
        con: Console,
        subtitle: str,
) -> str:
    con.print(f"\n[bold white]{escape(title)}[/bold white]")
    if subtitle:
        con.print(subtitle, style="dim")
    for idx, (_, label) in enumerate(options, start=1):
        con.print(f"  [{idx}] {escape(label)}")
    choices = [str(i) for i in range(1, len(options) + 1)]
    picked = Prompt.ask("Выберите пункт", choices=choices, default=str(default_index + 1))
    return options[int(picked) - 1][0]


def confirm_menu(
        title: str,
        default: bool = True,
        console: Console | None = None,
        subtitle: str = "",
        box_title: str = "ПОДТВЕРЖДЕНИЕ",
) -> bool:
    """Yes/No confirmation using arrow keys + Enter (question rendered clearly INSIDE panel)."""
    con = console or Console()
    opts = [("yes", "Да"), ("no", "Нет")]
    default_idx = 0 if default else 1

    if sys.platform != "win32" or not sys.stdin.isatty():
        ans = Prompt.ask(title, choices=["y", "n"], default="y" if default else "n")
        return ans == "y"

    try:
        import msvcrt
    except ImportError:
        ans = Prompt.ask(title, choices=["y", "n"], default="y" if default else "n")
        return ans == "y"

    cursor = default_idx

    def _render() -> Panel:
        body = Text()
        body.append(title + "\n", style="bold white")
        if subtitle:
            _append_markup_line(body, subtitle, base_style="dim")
        body.append("\n")

        for idx, (opt_id, label) in enumerate(opts):
            is_cur = idx == cursor
            if is_cur:
                color = "bold green" if opt_id == "yes" else "bold yellow"
                body.append("> ", style=color)
                body.append(f"{label}    ", style=color)
            else:
                body.append("  ")
                body.append(f"{label}    ", style="dim")
        body.append("\n\n")
        body.append("←/→ ↑/↓", style="bold yellow")
        body.append(" выбор  •  ", style="dim")
        body.append("Enter", style="bold yellow")
        body.append(" подтвердить", style="dim")

        panel_border_title = f"[dim]{box_title}[/dim]" if box_title else None
        return Panel(body, title=panel_border_title, border_style="cyan", padding=(1, 2))

    _flush_msvcrt()
    result = default

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                ext = msvcrt.getwch()
                if ext in ("H", "P", "K", "M"):
                    cursor = 1 - cursor
            elif ch in ("\r", "\n"):
                result = cursor == 0
                break
            elif ch.lower() in ("y", "д", "н", "1"):
                result = True
                break
            elif ch.lower() in ("n", "т", "2"):
                result = False
                break
            elif ch == "\x1b":
                result = False
                break
            elif ch == "\x03":
                raise KeyboardInterrupt
            live.update(_render(), refresh=True)

    color = "green" if result else "yellow"
    con.print(f"[dim]{escape(title)}:[/dim] [{color}]{'Да' if result else 'Нет'}[/{color}]")
    return result


def pause_enter(console: Console | None = None, text: str = "Нажмите Enter для продолжения...") -> None:
    con = console or Console()
    con.print(f"\n[dim]{escape(text)}[/dim]")
    try:
        import msvcrt

        _flush_msvcrt()
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n", " ", "\x1b"):
                break
            if ch == "\x03":
                raise KeyboardInterrupt
    except Exception:
        try:
            input()
        except EOFError:
            pass


def checkbox_menu(
        title: str,
        options: Sequence[tuple[str, str]],
        default_selected: Sequence[str] | None = None,
        console: Console | None = None,
        subtitle: str = "",
        require_one: bool = False,
        box_title: str = "МЕНЮ",
) -> list[str]:
    """
    Interactive checkbox menu using built-in Windows msvcrt + rich.live (title rendered INSIDE panel).
    Controls: Up/Down arrows, Space (toggle), A (toggle all), Enter (confirm), Esc (keep initial).
    """
    con = console or Console()
    initial = [opt_id for opt_id, _ in options if default_selected and opt_id in default_selected]
    selected = set(initial)

    if not options:
        return []

    if sys.platform != "win32" or not sys.stdin.isatty():
        return _fallback_numbered_checkbox(title, options, selected, con, subtitle, require_one)

    try:
        import msvcrt
    except ImportError:
        return _fallback_numbered_checkbox(title, options, selected, con, subtitle, require_one)

    cursor = 0
    notice = ""

    def _render() -> Panel:
        body = Text()
        if title:
            body.append(title + "\n", style="bold white")
        if subtitle:
            _append_markup_line(body, subtitle, base_style="dim")
        if title or subtitle:
            body.append("\n")

        for idx, (opt_id, label) in enumerate(options):
            is_cur = idx == cursor
            is_sel = opt_id in selected
            pointer = "> " if is_cur else "  "
            box = "[x]" if is_sel else "[ ]"

            if is_cur:
                body.append(pointer, style="bold cyan")
                body.append(f"{box} ", style="bold green" if is_sel else "bold white")
                body.append(f"{label}\n", style="bold cyan")
            else:
                body.append(pointer)
                body.append(f"{box} ", style="green" if is_sel else "dim")
                body.append(f"{label}\n", style="white" if is_sel else "dim")

        body.append("\n")
        body.append("↑/↓", style="bold yellow")
        body.append(" выбор  •  ", style="dim")
        body.append("Пробел", style="bold yellow")
        body.append(" отметить  •  ", style="dim")
        body.append("A", style="bold yellow")
        body.append(" все/ничего  •  ", style="dim")
        body.append("Enter", style="bold yellow")
        body.append(" подтвердить  •  ", style="dim")
        body.append("Esc", style="bold yellow")
        body.append(" отмена", style="dim")

        if notice:
            body.append(f"\n\n{notice}", style="bold yellow")

        panel_border_title = f"[dim]{box_title}[/dim]" if box_title else None
        return Panel(body, title=panel_border_title, border_style="cyan", padding=(1, 2))

    _flush_msvcrt()

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            ch = msvcrt.getwch()
            notice = ""

            if ch in ("\x00", "\xe0"):
                ext = msvcrt.getwch()
                if ext == "H":
                    cursor = (cursor - 1) % len(options)
                elif ext == "P":
                    cursor = (cursor + 1) % len(options)
            elif ch == " ":
                opt_id = options[cursor][0]
                if opt_id in selected:
                    selected.remove(opt_id)
                else:
                    selected.add(opt_id)
            elif ch.lower() in ("a", "ф"):
                if len(selected) == len(options):
                    selected.clear()
                else:
                    selected = {opt_id for opt_id, _ in options}
            elif ch.isdigit() and 1 <= int(ch) <= min(9, len(options)):
                idx = int(ch) - 1
                cursor = idx
                opt_id = options[idx][0]
                if opt_id in selected:
                    selected.remove(opt_id)
                else:
                    selected.add(opt_id)
            elif ch in ("\r", "\n"):
                if require_one and not selected:
                    notice = "Выберите хотя бы один пункт (Пробел)."
                else:
                    break
            elif ch == "\x1b":
                con.print(f"[dim]{escape(title)}:[/dim] [yellow]без изменений[/yellow]")
                return initial
            elif ch == "\x03":
                raise KeyboardInterrupt

            live.update(_render(), refresh=True)

    chosen = [opt_id for opt_id, _ in options if opt_id in selected]
    con.print(f"[dim]{escape(title)}:[/dim] [bold green]{', '.join(chosen) if chosen else 'ничего'}[/bold green]")
    return chosen


def _fallback_numbered_checkbox(
        title: str,
        options: Sequence[tuple[str, str]],
        selected: set[str],
        con: Console,
        subtitle: str,
        require_one: bool,
) -> list[str]:
    while True:
        con.print(f"\n[bold white]{escape(title)}[/bold white]")
        if subtitle:
            con.print(subtitle, style="dim")
        for idx, (opt_id, label) in enumerate(options, start=1):
            mark = "[bold green][x][/bold green]" if opt_id in selected else "[dim][ ][/dim]"
            con.print(f"  {mark} {idx}. {escape(label)}")
        raw = Prompt.ask(f"Переключить (1-{len(options)}) или Enter для подтверждения", default="").strip()
        if raw == "":
            if require_one and not selected:
                con.print("[yellow]Выберите хотя бы один пункт.[/yellow]")
                continue
            return [opt_id for opt_id, _ in options if opt_id in selected]
        for tok in raw.replace(",", " ").split():
            if tok.isdigit() and 1 <= int(tok) <= len(options):
                opt_id = options[int(tok) - 1][0]
                if opt_id in selected:
                    selected.remove(opt_id)
                else:
                    selected.add(opt_id)


def copy_to_clipboard(text: str) -> bool:
    try:
        escaped = text.replace("'", "''")
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Set-Clipboard -Value '{escaped}'"],
            capture_output=True,
            timeout=5,
        )
        if res.returncode == 0:
            return True
    except Exception as exc:
        logger.debug("Set-Clipboard failed: %s", exc)
    try:
        res = subprocess.run(["clip.exe"], input=text.encode("utf-16-le"), capture_output=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def offer_open_tg_link(link: str, console: Console, delay_sec: float = 0.0) -> None:
    """Print Telegram MTProto link prominently, copy to clipboard, and offer to open it in Telegram."""
    copied = copy_to_clipboard(link)
    copied_note = " (уже скопирована в буфер обмена)" if copied else ""
    console.print(Panel(
        f"[bold yellow]{link}[/bold yellow]\n"
        f"[dim]Ссылка для Telegram{copied_note}. Без WARP звонки не работают.[/dim]",
        title="[dim]TELEGRAM[/dim]",
        border_style="green",
    ))

    if confirm_menu("Открыть ссылку прокси в Telegram сейчас?", default=True, console=console):
        try:
            if delay_sec > 0:
                ms = int(delay_sec * 1000)
                flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
                subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        f"Start-Sleep -Milliseconds {ms}; Start-Process '{link}'",
                    ],
                    creationflags=flags,
                    close_fds=True,
                )
            else:
                os.startfile(link)
            console.print("[cyan]Открываю панель подключения прокси в Telegram...[/cyan]")
        except Exception as exc:
            logger.warning("Failed to open Telegram link: %s", exc)
            console.print(
                "[yellow]Не удалось открыть автоматически — вставьте ссылку из буфера в Telegram вручную.[/yellow]")
