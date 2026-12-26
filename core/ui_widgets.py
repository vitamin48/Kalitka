from __future__ import annotations

import logging
import os
import select
import shutil
import subprocess
import sys
from typing import Sequence

from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

from core.platform_utils import IS_LINUX, IS_WINDOWS, open_url_in_user_session, run_as_real_user

logger = logging.getLogger(__name__)


def _flush_input() -> None:
    if IS_WINDOWS:
        try:
            import msvcrt

            while msvcrt.kbhit():
                msvcrt.getwch()
        except Exception:
            pass
    elif IS_LINUX:
        try:
            import termios

            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
        except Exception:
            pass


def _read_key_windows() -> str:
    import msvcrt

    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):
        ext = msvcrt.getwch()
        return {
            "H": "UP",
            "P": "DOWN",
            "K": "LEFT",
            "M": "RIGHT",
        }.get(ext, "OTHER")
    if ch in ("\r", "\n"):
        return "ENTER"
    if ch == "\x1b":
        return "ESC"
    if ch == "\x03":
        raise KeyboardInterrupt
    return ch


def _read_key_linux() -> str:
    import termios
    import tty

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        b1 = os.read(fd, 1)
        if not b1 or b1 == b"\x03":
            raise KeyboardInterrupt
        if b1 == b"\x1b":
            if select.select([fd], [], [], 0.05)[0]:
                seq = os.read(fd, 8)
                if seq.startswith((b"[A", b"OA")):
                    return "UP"
                if seq.startswith((b"[B", b"OB")):
                    return "DOWN"
                if seq.startswith((b"[C", b"OC")):
                    return "RIGHT"
                if seq.startswith((b"[D", b"OD")):
                    return "LEFT"
                return "OTHER"
            return "ESC"
        if b1 in (b"\r", b"\n"):
            return "ENTER"

        code = b1[0]
        extra = 0
        if 0xC0 <= code <= 0xDF:
            extra = 1
        elif 0xE0 <= code <= 0xEF:
            extra = 2
        elif 0xF0 <= code <= 0xF7:
            extra = 3
        raw = b1
        for _ in range(extra):
            if select.select([fd], [], [], 0.02)[0]:
                raw += os.read(fd, 1)
        return raw.decode("utf-8", errors="ignore") or "OTHER"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def _read_key() -> str:
    if IS_WINDOWS:
        return _read_key_windows()
    if IS_LINUX:
        return _read_key_linux()
    raise NotImplementedError("Unsupported terminal input OS")


def _can_use_tui() -> bool:
    if not sys.stdin.isatty():
        return False
    if IS_WINDOWS:
        try:
            import msvcrt  # noqa: F401
            return True
        except ImportError:
            return False
    if IS_LINUX:
        try:
            import termios  # noqa: F401
            import tty  # noqa: F401
            return True
        except ImportError:
            return False
    return False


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
    """Single-choice arrow-key menu using msvcrt/termios + rich.live (title rendered INSIDE panel)."""
    con = console or Console()
    if not options:
        raise ValueError("select_menu requires at least one option")

    cursor = max(0, min(default_index, len(options) - 1))

    if not _can_use_tui():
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

    _flush_input()
    chosen_id: str | None = None
    chosen_label = ""

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            key = _read_key()
            if key == "UP":
                cursor = (cursor - 1) % len(options)
            elif key == "DOWN":
                cursor = (cursor + 1) % len(options)
            elif key == "ENTER":
                chosen_id, chosen_label = options[cursor]
                break
            elif key.isdigit() and 1 <= int(key) <= min(9, len(options)):
                cursor = int(key) - 1
                chosen_id, chosen_label = options[cursor]
                break
            elif key == "0":
                for opt_id, opt_label in options:
                    if opt_id in ("0", "exit", "back", "home"):
                        chosen_id, chosen_label = opt_id, opt_label
                        break
                if chosen_id is not None:
                    break
            elif key == "ESC" and allow_esc and esc_value is not None:
                chosen_id = esc_value
                chosen_label = "Назад"
                break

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

    if not _can_use_tui():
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

    _flush_input()
    result = default

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            key = _read_key()
            if key in ("UP", "DOWN", "LEFT", "RIGHT"):
                cursor = 1 - cursor
            elif key == "ENTER":
                result = cursor == 0
                break
            elif key.lower() in ("y", "д", "1"):
                result = True
                break
            elif key.lower() in ("n", "н", "т", "2"):
                result = False
                break
            elif key == "ESC":
                result = False
                break
            live.update(_render(), refresh=True)

    color = "green" if result else "yellow"
    con.print(f"[dim]{escape(title)}:[/dim] [{color}]{'Да' if result else 'Нет'}[/{color}]")
    return result


def pause_enter(console: Console | None = None, text: str = "Нажмите Enter для продолжения...") -> None:
    con = console or Console()
    con.print(f"\n[dim]{escape(text)}[/dim]")
    if _can_use_tui():
        try:
            _flush_input()
            while True:
                key = _read_key()
                if key in ("ENTER", " ", "ESC"):
                    return
        except KeyboardInterrupt:
            raise
        except Exception:
            pass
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
    Interactive checkbox menu using built-in msvcrt/termios + rich.live (title rendered INSIDE panel).
    Controls: Up/Down arrows, Space (toggle), A (toggle all), Enter (confirm), Esc (keep initial).
    """
    con = console or Console()
    initial = [opt_id for opt_id, _ in options if default_selected and opt_id in default_selected]
    selected = set(initial)

    if not options:
        return []

    if not _can_use_tui():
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

    _flush_input()

    with Live(_render(), console=con, auto_refresh=False, transient=True) as live:
        while True:
            key = _read_key()
            notice = ""

            if key == "UP":
                cursor = (cursor - 1) % len(options)
            elif key == "DOWN":
                cursor = (cursor + 1) % len(options)
            elif key == " ":
                opt_id = options[cursor][0]
                if opt_id in selected:
                    selected.remove(opt_id)
                else:
                    selected.add(opt_id)
            elif key.lower() in ("a", "ф"):
                if len(selected) == len(options):
                    selected.clear()
                else:
                    selected = {opt_id for opt_id, _ in options}
            elif key.isdigit() and 1 <= int(key) <= min(9, len(options)):
                idx = int(key) - 1
                cursor = idx
                opt_id = options[idx][0]
                if opt_id in selected:
                    selected.remove(opt_id)
                else:
                    selected.add(opt_id)
            elif key == "ENTER":
                if require_one and not selected:
                    notice = "Выберите хотя бы один пункт (Пробел)."
                else:
                    break
            elif key == "ESC":
                con.print(f"[dim]{escape(title)}:[/dim] [yellow]без изменений[/yellow]")
                return initial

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
    if IS_WINDOWS:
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

    if IS_LINUX:
        payload = text.encode("utf-8")
        for cmd in (
                ["wl-copy"],
                ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"],
        ):
            if shutil.which(cmd[0]):
                if run_as_real_user(cmd, input_bytes=payload, timeout=4.0):
                    return True
    return False


def offer_open_tg_link(link: str, console: Console, delay_sec: float = 0.0) -> None:
    """Print Telegram MTProto link prominently, copy to clipboard, and offer to open it in Telegram."""
    copied = copy_to_clipboard(link)
    copied_note = " (уже скопирована в буфер обмена)" if copied else ""
    console.print(Panel(
        f"[bold yellow]{link}[/bold yellow]\n"
        f"[dim]Ссылка для Telegram{copied_note}. Для звонков нужен WARP или Подписка (режим А/Б).[/dim]",
        title="[dim]TELEGRAM[/dim]",
        border_style="green",
    ))

    if confirm_menu("Открыть ссылку прокси в Telegram сейчас?", default=True, console=console):
        if IS_WINDOWS:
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
        elif IS_LINUX:
            if open_url_in_user_session(link):
                console.print("[cyan]Открываю панель подключения прокси в Telegram...[/cyan]")
            else:
                console.print(
                    "[yellow]Не удалось открыть автоматически (нет GUI или xdg-open) — вставьте ссылку выше в Telegram вручную.[/yellow]")
