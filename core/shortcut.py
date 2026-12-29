from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

from config.settings import APP_DIR, PROJECT_ROOT, ensure_app_dirs
from core.platform_utils import IS_LINUX, IS_WINDOWS, chown_to_real_user, get_real_home, has_linux_gui

logger = logging.getLogger(__name__)

SHORTCUT_NAME = "Kalitka.lnk"
LINUX_BIN_WRAPPER = Path("/usr/local/bin/kalitka")
LINUX_DESKTOP_FILENAME = "kalitka.desktop"


def _get_shortcut_folders() -> dict[str, Path]:
    """Resolve Desktop and Applications/Start Menu paths on Windows and Linux."""
    if IS_LINUX:
        real_home = get_real_home()
        desktop = real_home / "Desktop"
        if shutil.which("xdg-user-dir"):
            try:
                from core.platform_utils import get_real_user, get_user_gui_env

                env = get_user_gui_env()
                real_user = get_real_user()
                cmd = ["xdg-user-dir", "DESKTOP"]
                if os.geteuid() == 0 and real_user and real_user != "root" and shutil.which("sudo"):
                    cmd = ["sudo", "-u", real_user, "env", f"HOME={real_home}", *cmd]
                res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=4)
                if res.returncode == 0 and res.stdout.strip():
                    desktop = Path(res.stdout.strip())
            except Exception:
                pass
        apps_dir = real_home / ".local" / "share" / "applications"
        return {"desktop": desktop, "start_menu": apps_dir}

    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell;"
        "Write-Output ('DESKTOP=' + $ws.SpecialFolders.Item('Desktop'));"
        "Write-Output ('STARTMENU=' + $ws.SpecialFolders.Item('Programs'))"
    )
    desktop = Path.home() / "Desktop"
    start_menu = Path(os.environ.get("APPDATA",
                                     str(Path.home() / "AppData" / "Roaming"))) / "Microsoft" / "Windows" / "Start Menu" / "Programs"

    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        for line in res.stdout.splitlines():
            if line.startswith("DESKTOP="):
                val = line.split("=", 1)[1].strip()
                if val:
                    desktop = Path(val)
            elif line.startswith("STARTMENU="):
                val = line.split("=", 1)[1].strip()
                if val:
                    start_menu = Path(val)
    except Exception as exc:
        logger.debug("Failed to query WScript.Shell SpecialFolders: %s", exc)

    return {"desktop": desktop, "start_menu": start_menu}


def get_desktop_dir() -> Path:
    return _get_shortcut_folders()["desktop"]


def get_shortcut_paths() -> list[Path]:
    folders = _get_shortcut_folders()
    if IS_LINUX:
        paths = [folders["start_menu"] / LINUX_DESKTOP_FILENAME]
        if folders["desktop"].is_dir():
            paths.append(folders["desktop"] / LINUX_DESKTOP_FILENAME)
        return paths
    return [
        folders["desktop"] / SHORTCUT_NAME,
        folders["start_menu"] / SHORTCUT_NAME,
    ]


def has_shortcuts() -> bool:
    if IS_LINUX and LINUX_BIN_WRAPPER.exists():
        return True
    return any(p.exists() for p in get_shortcut_paths())


def has_all_shortcuts() -> bool:
    if IS_LINUX:
        if not LINUX_BIN_WRAPPER.exists():
            return False
        if not has_linux_gui():
            return True
    paths = get_shortcut_paths()
    return bool(paths) and all(p.exists() for p in paths)


def _resolve_icon_location() -> str:
    """Use assets/icon.ico if available (copied to APP_DIR), otherwise fallback to Windows network icon."""
    ensure_app_dirs()
    repo_icon = PROJECT_ROOT / "assets" / "icon.ico"
    runtime_icon = APP_DIR / "icon.ico"

    if repo_icon.exists():
        try:
            shutil.copy2(repo_icon, runtime_icon)
            return f"{runtime_icon},0"
        except Exception:
            return f"{repo_icon},0"

    if runtime_icon.exists():
        return f"{runtime_icon},0"

    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    return f"{sys_root}\\System32\\shell32.dll,13"


def _set_run_as_admin_flag(lnk_path: Path) -> None:
    """Enable 'Run as administrator' bit (SLDF_RUNAS_USER = 0x20 at offset 0x15) in MS-SHLLINK header."""
    data = bytearray(lnk_path.read_bytes())
    if len(data) > 0x15:
        data[0x15] = data[0x15] | 0x20
        lnk_path.write_bytes(bytes(data))


def _ensure_bom_launcher(launcher_ps1: Path, repo_install_ps1: Path) -> None:
    """Write launcher.ps1 strictly as UTF-8 with BOM so Windows PowerShell 5.1 -File parses Cyrillic cleanly."""
    src = repo_install_ps1 if repo_install_ps1.exists() else (launcher_ps1 if launcher_ps1.exists() else None)
    if src is None:
        return
    try:
        content = src.read_text(encoding="utf-8-sig")
        launcher_ps1.write_text(content, encoding="utf-8-sig")
    except Exception as exc:
        logger.warning("Failed to write UTF-8 BOM launcher.ps1: %s", exc)


def _create_linux_shortcuts() -> tuple[bool, list[str]]:
    ensure_app_dirs()
    launcher_sh = APP_DIR / "launcher.sh"
    repo_install_sh = PROJECT_ROOT / "install.sh"
    if repo_install_sh.exists() and not launcher_sh.exists():
        try:
            shutil.copy2(repo_install_sh, launcher_sh)
            os.chmod(launcher_sh, 0o755)
        except OSError as exc:
            logger.debug("Could not copy install.sh -> launcher.sh: %s", exc)

    messages: list[str] = []
    if launcher_sh.exists():
        wrapper_body = (
            "#!/usr/bin/env bash\n"
            f'LAUNCHER="{launcher_sh}"\n'
            'if [[ "$(id -u)" -ne 0 ]]; then\n'
            '    exec sudo bash "$LAUNCHER" "$@"\n'
            "fi\n"
            'exec bash "$LAUNCHER" "$@"\n'
        )
    else:
        # Keep sys.executable unresolved so Linux venv symlink stays bound to /opt/kalitka/venv
        py_exe = sys.executable
        main_py = str(PROJECT_ROOT / "main.py")
        wrapper_body = (
            "#!/usr/bin/env bash\n"
            'if [[ "$(id -u)" -ne 0 ]]; then\n'
            f'    exec sudo "{py_exe}" "{main_py}" "$@"\n'
            "fi\n"
            f'exec "{py_exe}" "{main_py}" "$@"\n'
        )

    try:
        LINUX_BIN_WRAPPER.parent.mkdir(parents=True, exist_ok=True)
        LINUX_BIN_WRAPPER.write_text(wrapper_body, encoding="utf-8")
        os.chmod(LINUX_BIN_WRAPPER, 0o755)
        messages.append(f"Создана команда терминала: {LINUX_BIN_WRAPPER} (запуск: kalitka)")
    except Exception as exc:
        logger.warning("Failed to create %s: %s", LINUX_BIN_WRAPPER, exc)
        messages.append(f"Не удалось создать {LINUX_BIN_WRAPPER}: {exc}")

    if not has_linux_gui():
        return True, messages

    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Kalitka\n"
        "Comment=Kalitka — настройка и диагностика модулей\n"
        f"Exec={LINUX_BIN_WRAPPER}\n"
        "Icon=network-vpn\n"
        "Terminal=true\n"
        "Categories=Network;Utility;\n"
    )
    all_ok = True
    for entry_path in get_shortcut_paths():
        try:
            entry_path.parent.mkdir(parents=True, exist_ok=True)
            chown_to_real_user(entry_path.parent)
            entry_path.write_text(desktop_content, encoding="utf-8")
            os.chmod(entry_path, 0o755)
            chown_to_real_user(entry_path)
            messages.append(f"Создан ярлык: {entry_path}")
        except Exception as exc:
            all_ok = False
            logger.warning("Failed to create desktop shortcut %s: %s", entry_path, exc)
            messages.append(f"Не удалось создать ярлык {entry_path}: {exc}")
    return all_ok, messages


def create_shortcuts() -> tuple[bool, list[str]]:
    """
    Create Desktop & Start Menu shortcuts (Windows .lnk or Linux .desktop + /usr/local/bin/kalitka).
    """
    if IS_LINUX:
        return _create_linux_shortcuts()
    if not IS_WINDOWS:
        return False, ["Неподдерживаемая ОС для ярлыков."]

    ensure_app_dirs()
    launcher_ps1 = APP_DIR / "launcher.ps1"
    repo_install_ps1 = PROJECT_ROOT / "install.ps1"

    _ensure_bom_launcher(launcher_ps1, repo_install_ps1)

    if launcher_ps1.exists():
        target_path = f"{os.environ.get('SystemRoot', r'C:\Windows')}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        arguments = f'-NoProfile -ExecutionPolicy Bypass -File "{launcher_ps1}"'
        working_dir = str(APP_DIR)
        mode_desc = "гибридный лаунчер (автообновление с GitHub + оффлайн-запуск)"
    else:
        target_path = str(Path(sys.executable).resolve())
        arguments = f'"{PROJECT_ROOT / "main.py"}"'
        working_dir = str(PROJECT_ROOT)
        mode_desc = "локальный запуск Python"

    icon_loc = _resolve_icon_location()
    paths = get_shortcut_paths()
    messages: list[str] = []
    all_ok = True

    for lnk_path in paths:
        lnk_path.parent.mkdir(parents=True, exist_ok=True)
        ps_create = (
            "$ws = New-Object -ComObject WScript.Shell;"
            f"$sc = $ws.CreateShortcut('{str(lnk_path).replace(chr(39), chr(39) * 2)}');"
            f"$sc.TargetPath = '{target_path.replace(chr(39), chr(39) * 2)}';"
            f"$sc.Arguments = '{arguments.replace(chr(39), chr(39) * 2)}';"
            f"$sc.WorkingDirectory = '{working_dir.replace(chr(39), chr(39) * 2)}';"
            f"$sc.IconLocation = '{icon_loc.replace(chr(39), chr(39) * 2)}';"
            "$sc.Description = 'Kalitka — запуск и диагностика модулей';"
            "$sc.Save()"
        )
        try:
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_create],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
            )
            if res.returncode != 0 or not lnk_path.exists():
                raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "Shortcut file not created")
            _set_run_as_admin_flag(lnk_path)
            messages.append(f"Создан ярлык ({mode_desc}): {lnk_path}")
            logger.info("Created elevated shortcut: %s -> %s %s", lnk_path, target_path, arguments)
        except Exception as exc:
            all_ok = False
            logger.exception("Failed to create shortcut %s: %s", lnk_path, exc)
            messages.append(f"Не удалось создать ярлык {lnk_path}: {exc}")

    return all_ok, messages


def remove_shortcuts() -> list[str]:
    removed: list[str] = []
    if IS_LINUX and LINUX_BIN_WRAPPER.exists():
        try:
            LINUX_BIN_WRAPPER.unlink()
            removed.append(f"Удалена команда: {LINUX_BIN_WRAPPER}")
        except Exception as exc:
            removed.append(f"Не удалось удалить {LINUX_BIN_WRAPPER}: {exc}")

    for lnk_path in get_shortcut_paths():
        if lnk_path.exists():
            try:
                lnk_path.unlink()
                removed.append(f"Удалён ярлык: {lnk_path}")
                logger.info("Removed shortcut: %s", lnk_path)
            except Exception as exc:
                removed.append(f"Не удалось удалить ярлык {lnk_path}: {exc}")
    return removed
