from __future__ import annotations

import logging
import shutil
import subprocess
import sys
import time
from pathlib import Path

from config.settings import (
    APP_DIR,
    SERVICE_NAME,
    shutdown_logging,
)
from core.orchestrator import (
    ALL_APP_BINARIES,
    remove_combine_autostart,
    remove_geo_updater_task,
    stop_all_combine_processes,
    stop_app_processes,
)
from core.security_check import remove_defender_exclusion
from core.shortcut import remove_shortcuts

logger = logging.getLogger(__name__)


def _run_sc(args: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    logger.debug("Running sc.exe %s", args)
    res = subprocess.run(
        ["sc.exe"] + args,
        capture_output=True,
        text=True,
        encoding="cp866",
        errors="replace",
        timeout=timeout,
    )
    logger.debug("sc.exe rc=%s stdout=%r stderr=%r", res.returncode, res.stdout.strip(), res.stderr.strip())
    return res


def get_service_status() -> tuple[bool, bool, str]:
    res = _run_sc(["query", SERVICE_NAME])
    if res.returncode != 0:
        return False, False, "НЕ УСТАНОВЛЕНА"

    state_line = "УСТАНОВЛЕНА"
    is_running = False
    for line in res.stdout.splitlines():
        if "STATE" in line or "СОСТОЯНИЕ" in line:
            state_line = line.strip()
            if "RUNNING" in line.upper():
                is_running = True
            break
    return True, is_running, state_line


def stop_and_delete_service() -> tuple[bool, str]:
    installed, _, _ = get_service_status()
    if not installed:
        return True, "Служба не была установлена."

    _run_sc(["stop", SERVICE_NAME])
    for _ in range(10):
        _, running, _ = get_service_status()
        if not running:
            break
        time.sleep(0.4)

    del_res = _run_sc(["delete", SERVICE_NAME])
    if del_res.returncode != 0:
        return False, f"Ошибка удаления службы: {del_res.stdout.strip() or del_res.stderr.strip()}"
    time.sleep(0.5)
    return True, f"Служба '{SERVICE_NAME}' остановлена и удалена."


def cleanup_windivert_driver() -> list[str]:
    messages: list[str] = []
    for drv in ("WinDivert", "WinDivert14"):
        res = _run_sc(["query", drv])
        if res.returncode == 0:
            _run_sc(["stop", drv])
            time.sleep(0.3)
            del_res = _run_sc(["delete", drv])
            if del_res.returncode == 0:
                messages.append(f"Драйвер {drv} остановлен и выгружен.")
            else:
                messages.append(f"Драйвер {drv}: {del_res.stdout.strip() or del_res.stderr.strip()}")
    return messages


def complete_uninstall() -> tuple[bool, list[str]]:
    report: list[str] = []

    report.append(remove_combine_autostart())
    report.append(remove_geo_updater_task())
    report.extend(stop_all_combine_processes())

    ok, msg = stop_and_delete_service()
    report.append(msg)

    # Second safe pass scoped strictly to APP_DIR (never touches unrelated sing-box/deno/etc.)
    report.extend(stop_app_processes(ALL_APP_BINARIES, retries=2))

    time.sleep(0.5)
    report.extend(cleanup_windivert_driver())
    report.extend(remove_shortcuts())

    rem_ok, rem_msg = remove_defender_exclusion(APP_DIR)
    if rem_ok:
        report.append(rem_msg)

    shutdown_logging()
    time.sleep(0.3)

    if not APP_DIR.exists():
        report.append("Файлы приложения уже отсутствовали.")
        return True, report

    running_inside_app_dir = False
    try:
        exe_resolved = Path(sys.executable).resolve()
        app_resolved = APP_DIR.resolve()
        running_inside_app_dir = str(exe_resolved).lower().startswith(str(app_resolved).lower() + "\\")
    except Exception:
        pass

    if not running_inside_app_dir:
        try:
            shutil.rmtree(APP_DIR)
            report.append(f"Папка приложения полностью удалена: {APP_DIR}")
            return True, report
        except Exception as exc:
            report.append(f"Не удалось полностью удалить {APP_DIR}: {exc}")
            return False, report

    for child in list(APP_DIR.iterdir()):
        if child.name.lower() == "py":
            continue
        try:
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        except Exception:
            pass

    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        ["cmd.exe", "/c", f'ping 127.0.0.1 -n 3 > nul & rmdir /s /q "{APP_DIR}"'],
        creationflags=flags,
        close_fds=True,
    )
    report.append(f"Все данные удалены; портативный Python в {APP_DIR} будет удалён через 2 секунды после выхода.")
    return True, report
