from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")


def get_normalized_arch() -> str:
    """Normalize CPU architecture across x86_64, arm64, armv7, mips, and mipsel (router-ready)."""
    raw = (platform.machine() or "").strip().lower()
    if raw in ("x86_64", "amd64", "x64"):
        return "amd64"
    if raw in ("aarch64", "arm64", "armv8l", "armv8b"):
        return "arm64"
    if raw.startswith("armv7") or raw in ("armhf", "arm"):
        return "armv7"
    if raw in ("i386", "i686", "x86"):
        return "386"
    if raw in ("mips64el", "mipsel", "mipsle"):
        return "mipsel"
    if raw.startswith("mips"):
        return "mips"
    return raw or "amd64"


def get_real_user() -> str:
    """Return the actual desktop user name even when running via sudo on Linux."""
    if IS_WINDOWS:
        return (os.environ.get("USERNAME") or "").strip()
    sudo_user = (os.environ.get("SUDO_USER") or "").strip()
    if sudo_user and sudo_user != "root":
        return sudo_user
    return (os.environ.get("USER") or os.environ.get("LOGNAME") or "root").strip()


def get_real_home() -> Path:
    """Return the real user's home directory (avoids /root when launched via sudo)."""
    if IS_WINDOWS:
        return Path.home()
    real_user = get_real_user()
    if real_user and real_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(real_user).pw_dir)
        except Exception:
            pass
    return Path.home()


def get_user_gui_env() -> dict[str, str]:
    """Build environment variables needed for GUI apps (xdg-open / wl-copy / xclip) under sudo."""
    env = os.environ.copy()
    if not IS_LINUX:
        return env

    real_user = get_real_user()
    if real_user and real_user != "root":
        try:
            import pwd

            pw = pwd.getpwnam(real_user)
            uid = pw.pw_uid
            env["HOME"] = pw.pw_dir
            env["USER"] = real_user
            env["LOGNAME"] = real_user
            runtime_dir = f"/run/user/{uid}"
            if Path(runtime_dir).is_dir():
                env.setdefault("XDG_RUNTIME_DIR", runtime_dir)
                bus_sock = Path(runtime_dir) / "bus"
                if bus_sock.exists():
                    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
                if not env.get("WAYLAND_DISPLAY"):
                    wayland_sock = Path(runtime_dir) / "wayland-0"
                    if wayland_sock.exists():
                        env["WAYLAND_DISPLAY"] = "wayland-0"
        except Exception:
            pass

    if not env.get("DISPLAY") and Path("/tmp/.X11-unix/X0").exists():
        env["DISPLAY"] = ":0"
    return env


def has_linux_gui() -> bool:
    if not IS_LINUX:
        return False
    env = get_user_gui_env()
    return bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))


def run_as_real_user(
        cmd: list[str],
        *,
        background: bool = False,
        input_bytes: bytes | None = None,
        timeout: float = 5.0,
) -> bool:
    """Run a user-session command on Linux (dropping root back to SUDO_USER when applicable)."""
    if not IS_LINUX:
        return False

    env = get_user_gui_env()
    real_user = get_real_user()
    full_cmd = list(cmd)
    if os.geteuid() == 0 and real_user and real_user != "root" and shutil.which("sudo"):
        keep_keys = [k for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME")
                     if env.get(k)]
        env_args = [f"{k}={env[k]}" for k in keep_keys]
        full_cmd = ["sudo", "-u", real_user, "env", *env_args, *cmd]

    try:
        if background:
            subprocess.Popen(
                full_cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        res = subprocess.run(
            full_cmd,
            input=input_bytes,
            env=env,
            capture_output=True,
            timeout=timeout,
        )
        return res.returncode == 0
    except Exception as exc:
        logger.debug("run_as_real_user(%s) failed: %s", cmd, exc)
        return False


def open_url_in_user_session(url: str) -> bool:
    """Open an http(s), file path, or tg:// URI in the user's desktop browser / Telegram client."""
    if IS_WINDOWS:
        try:
            os.startfile(url)
            return True
        except Exception:
            try:
                subprocess.Popen(["cmd.exe", "/c", "start", "", url])
                return True
            except Exception as exc:
                logger.warning("Failed to open URL %s: %s", url, exc)
                return False

    if IS_LINUX:
        if not has_linux_gui() or not shutil.which("xdg-open"):
            return False
        return run_as_real_user(["xdg-open", url], background=True)

    return False


def edit_text_file(file_path: Path, console: Console) -> bool:
    """Open a text file in Notepad (Windows) or $EDITOR / nano / vi (Linux)."""
    if IS_WINDOWS:
        from core.ui_widgets import pause_enter

        try:
            subprocess.Popen(["notepad.exe", str(file_path)])
            pause_enter(console, f"Отредактируйте {file_path.name} в Блокноте, сохраните и нажмите Enter...")
            return True
        except Exception as exc:
            console.print(f"[red]Не удалось открыть Блокнот: {exc}[/red]")
            return False

    if IS_LINUX:
        editor = (os.environ.get("EDITOR") or "").strip()
        if editor and not shutil.which(editor):
            editor = ""
        if not editor:
            for cand in ("nano", "vim", "vi"):
                found = shutil.which(cand)
                if found:
                    editor = found
                    break
        if not editor:
            console.print(f"[yellow]Текстовый редактор не найден. Отредактируйте файл вручную: {file_path}[/yellow]")
            return False
        try:
            res = subprocess.run([editor, str(file_path)])
            return res.returncode == 0
        except Exception as exc:
            console.print(f"[red]Не удалось открыть редактор {editor}: {exc}[/red]")
            return False

    return False


def chown_to_real_user(path: Path) -> None:
    if not IS_LINUX or os.geteuid() != 0:
        return
    real_user = get_real_user()
    if not real_user or real_user == "root":
        return
    try:
        import pwd

        pw = pwd.getpwnam(real_user)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except Exception:
        pass
