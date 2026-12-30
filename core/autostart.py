from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from config.settings import (
    APP_DIR,
    AUTOSTART_TASK_NAME,
    BG_RUNNER_PS1,
    COMBO_TUNNEL_MODES,
    GEO_BG_RUNNER_PS1,
    GEO_LAUNCH_VBS,
    GEO_OUTBOUNDS_FILE,
    GEO_TASK_NAME,
    LAUNCH_VBS,
    LINUX_BG_RUNNER_SH,
    LINUX_BG_STOP_SH,
    LOGS_DIR,
    PROJECT_ROOT,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    TG_PROXY_EXE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
)
from core.engine import build_winws2_args
from core.linux_firewall import DEFAULT_FWMARK, FWMARK_RULE_PREF, render_kalitka_nft_script
from core.platform_utils import IS_LINUX
from core.proc_status import _configure_linux_tun_dns, _wait_adapter_up, get_active_tunnel
from core.tunnel_lifecycle import WATCHDOG_SCRIPT
from core.updater import BundlePaths
from modules.router_singbox import write_singbox_config
from modules.telegram import build_tg_proxy_args
from modules.warp import build_usque_args

logger = logging.getLogger(__name__)

LINUX_SERVICE_NAME = "kalitka.service"
LINUX_SERVICE_UNIT = Path("/etc/systemd/system/kalitka.service")
LINUX_GEO_SERVICE_UNIT = Path("/etc/systemd/system/kalitka-geo.service")
LINUX_GEO_TIMER_NAME = "kalitka-geo.timer"
LINUX_GEO_TIMER_UNIT = Path("/etc/systemd/system/kalitka-geo.timer")


def _is_task_installed(task_name: str) -> bool:
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", task_name],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=6,
        )
        return res.returncode == 0
    except Exception:
        return False


def _is_systemd_unit_enabled(unit_name: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        res = subprocess.run(["systemctl", "is-enabled", unit_name], capture_output=True, text=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def is_autostart_installed() -> bool:
    if IS_LINUX:
        return LINUX_SERVICE_UNIT.exists() and _is_systemd_unit_enabled(LINUX_SERVICE_NAME)
    return _is_task_installed(AUTOSTART_TASK_NAME)


def is_geo_updater_installed() -> bool:
    if IS_LINUX:
        return LINUX_GEO_TIMER_UNIT.exists() and _is_systemd_unit_enabled(LINUX_GEO_TIMER_NAME)
    return _is_task_installed(GEO_TASK_NAME)


def remove_combine_autostart() -> str:
    if IS_LINUX:
        if not LINUX_SERVICE_UNIT.exists() and not _is_systemd_unit_enabled(LINUX_SERVICE_NAME):
            return "Автозапуск systemd (kalitka.service) не был установлен."
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", LINUX_SERVICE_NAME], capture_output=True, timeout=10)
        try:
            LINUX_SERVICE_UNIT.unlink(missing_ok=True)
        except OSError:
            pass
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        return "Автозапуск systemd (kalitka.service) отключён и удалён."

    if not is_autostart_installed():
        return "Задача автозапуска Kalitka не была установлена."
    res = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"],
        capture_output=True,
        text=True,
        encoding="cp866",
        errors="replace",
        timeout=8,
    )
    if res.returncode == 0:
        return f"Задача автозапуска '{AUTOSTART_TASK_NAME}' удалена."
    return f"Не удалось удалить задачу '{AUTOSTART_TASK_NAME}': {res.stdout.strip() or res.stderr.strip()}"


def remove_geo_updater_task() -> str:
    if IS_LINUX:
        if not LINUX_GEO_TIMER_UNIT.exists() and not LINUX_GEO_SERVICE_UNIT.exists():
            return "Таймер обновления подписки не был установлен."
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", "--now", LINUX_GEO_TIMER_NAME], capture_output=True, timeout=10)
        for p in (LINUX_GEO_TIMER_UNIT, LINUX_GEO_SERVICE_UNIT):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        return f"Таймер автообновления '{LINUX_GEO_TIMER_NAME}' удалён."

    if not is_geo_updater_installed():
        return "Задача обновления подписки не была установлена."
    res = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", GEO_TASK_NAME, "/F"],
        capture_output=True,
        text=True,
        encoding="cp866",
        errors="replace",
        timeout=8,
    )
    if res.returncode == 0:
        return f"Задача '{GEO_TASK_NAME}' удалена."
    return f"Не удалось удалить задачу '{GEO_TASK_NAME}': {res.stdout.strip() or res.stderr.strip()}"


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def install_geo_updater_task() -> tuple[bool, str]:
    """Install hidden scheduled refresh every 5 min (hourly refresh + emergency 0-alive reload)."""
    script_path = PROJECT_ROOT / "geo_refresh.py"
    # Keep sys.executable unresolved so Linux venv symlink stays bound to /opt/kalitka/venv
    py_exe = Path(sys.executable)

    if IS_LINUX:
        if not shutil.which("systemctl"):
            return False, "systemd (systemctl) не найден в системе."
        service_body = (
            "[Unit]\n"
            "Description=Kalitka Subscription Auto-Refresh\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"WorkingDirectory={PROJECT_ROOT}\n"
            f"ExecStart={shlex.quote(str(py_exe))} {shlex.quote(str(script_path))} --tick\n"
        )
        timer_body = (
            "[Unit]\n"
            "Description=Run Kalitka Subscription Auto-Refresh every 5 minutes\n\n"
            "[Timer]\n"
            "OnBootSec=1min\n"
            "OnUnitActiveSec=5min\n"
            "Persistent=true\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        LINUX_GEO_SERVICE_UNIT.parent.mkdir(parents=True, exist_ok=True)
        LINUX_GEO_SERVICE_UNIT.write_text(service_body, encoding="utf-8")
        LINUX_GEO_TIMER_UNIT.write_text(timer_body, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        res = subprocess.run(
            ["systemctl", "enable", "--now", LINUX_GEO_TIMER_NAME],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip()
            return False, f"Ошибка включения {LINUX_GEO_TIMER_NAME}: {err}"
        return True, f"Таймер автообновления подписки '{LINUX_GEO_TIMER_NAME}' установлен (каждые 5 мин, обновление раз в час)."

    geo_arg_str = subprocess.list2cmdline([str(script_path), "--tick"])
    ps_lines = [
        '$ErrorActionPreference = "SilentlyContinue"',
        f'$pyExe = {_ps_quote(str(py_exe))}',
        f'$workDir = {_ps_quote(str(PROJECT_ROOT))}',
        f'$geoArgStr = {_ps_quote(geo_arg_str)}',
        'Start-Process -FilePath $pyExe -WorkingDirectory $workDir -ArgumentList $geoArgStr -WindowStyle Hidden',
    ]
    GEO_BG_RUNNER_PS1.write_text("\r\n".join(ps_lines) + "\r\n", encoding="utf-8-sig")

    vbs_code = (
        'Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
        'ps1 = fso.GetParentFolderName(WScript.ScriptFullName) & "\\geo-runner.ps1"\r\n'
        'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False\r\n'
    )
    GEO_LAUNCH_VBS.write_text(vbs_code, encoding="ascii")

    ps_register = (
        "$ErrorActionPreference = 'Stop';"
        "$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        f"$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '//B \"{GEO_LAUNCH_VBS}\"';"
        "$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5);"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 12);"
        "$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest;"
        f"Register-ScheduledTask -TaskName '{GEO_TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_register],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=12,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip()
        logger.error("Failed to register %s: %s", GEO_TASK_NAME, err)
        return False, f"Ошибка регистрации задачи '{GEO_TASK_NAME}': {err}"
    return True, f"Задача автообновления подписки '{GEO_TASK_NAME}' установлена (проверка каждые 5 мин, обновление раз в час)."


def _write_linux_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    from core.orchestrator import build_combined_winws2_raw_args

    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(state)
    # Keep sys.executable unresolved so Linux venv symlink stays bound to /opt/kalitka/venv
    py_exe = sys.executable
    mark_spec = f"{hex(DEFAULT_FWMARK)}/{hex(DEFAULT_FWMARK)}"

    lines: list[str] = [
        "#!/usr/bin/env bash",
        "set -u",
        f"mkdir -p {shlex.quote(str(LOGS_DIR))}",
        f"{shlex.quote(py_exe)} -c 'import sys; sys.path.insert(0, {shlex.quote(str(PROJECT_ROOT))}); from core.orchestrator import stop_all_combine_processes; stop_all_combine_processes()' >/dev/null 2>&1 || true",
    ]

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            nft_script = render_kalitka_nft_script()
            dpi_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
            dpi_cmd = " ".join(shlex.quote(tok) for tok in [str(bundle.winws2_exe), *dpi_args])
            lines.extend([
                "nft delete table inet kalitka >/dev/null 2>&1 || true",
                "nft -f - <<'KALITKA_NFT'",
                nft_script.rstrip("\n"),
                "KALITKA_NFT",
                f"ip -4 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -6 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -4 rule add fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"ip -6 rule add fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
                f"cd {shlex.quote(str(bundle.winws2_exe.parent))}",
                f"nohup {dpi_cmd} </dev/null >/dev/null 2>&1 &",
                "sleep 0.9",
            ])

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_args = build_tg_proxy_args(state, with_log_file=True)
        tg_cmd = " ".join(shlex.quote(tok) for tok in [str(TG_PROXY_EXE), *tg_args])
        lines.append(f"nohup {tg_cmd} </dev/null >/dev/null 2>&1 &")

    if tunnel in ("warp", *COMBO_TUNNEL_MODES) and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_args = build_usque_args(state)
        usque_cmd = " ".join(shlex.quote(tok) for tok in [str(USQUE_EXE), *usque_args])
        warp_port = int(state.get("warp_socks_port") or 1080)
        lines.extend([
            f"nohup {usque_cmd} </dev/null >{shlex.quote(str(USQUE_LOG_FILE))} 2>&1 &",
            f"for _i in $(seq 1 20); do {shlex.quote(py_exe)} -c 'import socket; s=socket.create_connection((\"127.0.0.1\", {warp_port}), 0.3); s.close()' >/dev/null 2>&1 && break; sleep 0.25; done",
            "sleep 0.4",
        ])
        if SINGBOX_EXE.exists():
            write_singbox_config(state, active, tunnel_mode=tunnel)
            sb_cmd = " ".join(shlex.quote(tok) for tok in [str(SINGBOX_EXE), "run", "-c", str(SINGBOX_CONFIG_FILE)])
            lines.extend([
                f"nohup {sb_cmd} </dev/null >/dev/null 2>&1 &",
                "for _i in $(seq 1 40); do ip link show dev kalitka-tun >/dev/null 2>&1 && break; sleep 0.5; done",
                "if command -v resolvectl >/dev/null 2>&1 && [ -d /run/systemd/resolve ]; then",
                '    resolvectl dns kalitka-tun 172.19.0.2 >/dev/null 2>&1 || true',
                '    resolvectl domain kalitka-tun "~." >/dev/null 2>&1 || true',
                "    resolvectl flush-caches >/dev/null 2>&1 || true",
                "fi",
            ])
            if tunnel in COMBO_TUNNEL_MODES and WATCHDOG_SCRIPT.exists():
                wd_cmd = " ".join(shlex.quote(tok) for tok in [py_exe, str(WATCHDOG_SCRIPT)])
                lines.append(f"cd {shlex.quote(str(PROJECT_ROOT))} && nohup {wd_cmd} </dev/null >/dev/null 2>&1 &")
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        write_singbox_config(state, active, tunnel_mode="geo")
        sb_cmd = " ".join(shlex.quote(tok) for tok in [str(SINGBOX_EXE), "run", "-c", str(SINGBOX_CONFIG_FILE)])
        lines.extend([
            f"nohup {sb_cmd} </dev/null >/dev/null 2>&1 &",
            "for _i in $(seq 1 40); do ip link show dev kalitka-tun >/dev/null 2>&1 && break; sleep 0.5; done",
            "if command -v resolvectl >/dev/null 2>&1 && [ -d /run/systemd/resolve ]; then",
            '    resolvectl dns kalitka-tun 172.19.0.2 >/dev/null 2>&1 || true',
            '    resolvectl domain kalitka-tun "~." >/dev/null 2>&1 || true',
            "    resolvectl flush-caches >/dev/null 2>&1 || true",
            "fi",
        ])

    LINUX_BG_RUNNER_SH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(LINUX_BG_RUNNER_SH, 0o755)

    stop_lines = [
        "#!/usr/bin/env bash",
        "set -u",
        f"{shlex.quote(py_exe)} -c 'import sys; sys.path.insert(0, {shlex.quote(str(PROJECT_ROOT))}); from core.orchestrator import stop_all_combine_processes; stop_all_combine_processes()' >/dev/null 2>&1 || true",
        f"ip -4 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
        f"ip -6 rule del fwmark {mark_spec} lookup main pref {FWMARK_RULE_PREF} >/dev/null 2>&1 || true",
        "nft delete table inet kalitka >/dev/null 2>&1 || true",
        "if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches >/dev/null 2>&1 || true; fi",
    ]
    LINUX_BG_STOP_SH.write_text("\n".join(stop_lines) + "\n", encoding="utf-8")
    os.chmod(LINUX_BG_STOP_SH, 0o755)


def _write_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    """Generate platform startup scripts (bg-runner.sh on Linux or bg-runner.ps1 + launch-hidden.vbs on Windows)."""
    if IS_LINUX:
        _write_linux_autostart_scripts(bundle, state, enabled_modules)
        return

    from core.orchestrator import build_combined_winws2_raw_args

    active = [m for m in enabled_modules if m != "discord"]
    tunnel = get_active_tunnel(state)
    py_exe = sys.executable
    lines: list[str] = [
        '$ErrorActionPreference = "SilentlyContinue"',
        f'$AppDir = {_ps_quote(str(APP_DIR))}',
        f'$LogsDir = {_ps_quote(str(LOGS_DIR))}',
        'if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }',
    ]

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
            winws_arg_str = subprocess.list2cmdline(winws_args)
            lines.extend([
                f'$winwsExe = {_ps_quote(str(bundle.winws2_exe))}',
                f'$winwsDir = {_ps_quote(str(bundle.winws2_exe.parent))}',
                f'$winwsArgStr = {_ps_quote(winws_arg_str)}',
                'Start-Process -FilePath $winwsExe -WorkingDirectory $winwsDir -ArgumentList $winwsArgStr -WindowStyle Hidden',
                'Start-Sleep -Milliseconds 900',
            ])

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_args = build_tg_proxy_args(state, with_log_file=True)
        tg_arg_str = subprocess.list2cmdline(tg_args)
        lines.extend([
            f'$tgExe = {_ps_quote(str(TG_PROXY_EXE))}',
            f'$tgArgStr = {_ps_quote(tg_arg_str)}',
            'Start-Process -FilePath $tgExe -ArgumentList $tgArgStr -WindowStyle Hidden',
        ])

    if tunnel in ("warp", *COMBO_TUNNEL_MODES) and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_args = build_usque_args(state)
        usque_arg_str = subprocess.list2cmdline(usque_args)
        usque_cmd_line = f'/s /c ""{USQUE_EXE}" {usque_arg_str} > "{USQUE_LOG_FILE}" 2>&1"'
        warp_port = int(state.get("warp_socks_port") or 1080)
        lines.extend([
            f'$usqueCmdLine = {_ps_quote(usque_cmd_line)}',
            'Start-Process -FilePath "cmd.exe" -ArgumentList $usqueCmdLine -WindowStyle Hidden',
            'for ($i = 0; $i -lt 20; $i++) {',
            f'  try {{ $c = New-Object Net.Sockets.TcpClient("127.0.0.1", {warp_port}); $c.Close(); break }} catch {{ Start-Sleep -Milliseconds 250 }}',
            '}',
            'Start-Sleep -Milliseconds 500',
        ])
        if SINGBOX_EXE.exists():
            write_singbox_config(state, active, tunnel_mode=tunnel)
            sb_arg_str = subprocess.list2cmdline(["run", "-c", str(SINGBOX_CONFIG_FILE)])
            lines.extend([
                f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
                f'$sbArgStr = {_ps_quote(sb_arg_str)}',
                'Start-Process -FilePath $sbExe -ArgumentList $sbArgStr -WindowStyle Hidden',
            ])
            if tunnel in COMBO_TUNNEL_MODES and WATCHDOG_SCRIPT.exists():
                wd_arg_str = subprocess.list2cmdline([str(WATCHDOG_SCRIPT)])
                lines.extend([
                    'Start-Sleep -Seconds 2',
                    f'$wdPy = {_ps_quote(py_exe)}',
                    f'$wdDir = {_ps_quote(str(PROJECT_ROOT))}',
                    f'$wdArgs = {_ps_quote(wd_arg_str)}',
                    'Start-Process -FilePath $wdPy -WorkingDirectory $wdDir -ArgumentList $wdArgs -WindowStyle Hidden',
                ])
    elif tunnel == "geo" and SINGBOX_EXE.exists() and GEO_OUTBOUNDS_FILE.exists():
        write_singbox_config(state, active, tunnel_mode="geo")
        sb_arg_str = subprocess.list2cmdline(["run", "-c", str(SINGBOX_CONFIG_FILE)])
        lines.extend([
            f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
            f'$sbArgStr = {_ps_quote(sb_arg_str)}',
            'Start-Process -FilePath $sbExe -ArgumentList $sbArgStr -WindowStyle Hidden',
        ])

    # UTF-8 with BOM is required so Windows PowerShell 5.1 (-File) parses Cyrillic paths cleanly
    BG_RUNNER_PS1.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8-sig")

    vbs_code = (
        'Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
        'ps1 = fso.GetParentFolderName(WScript.ScriptFullName) & "\\bg-runner.ps1"\r\n'
        'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False\r\n'
    )
    LAUNCH_VBS.write_text(vbs_code, encoding="ascii")


def update_autostart_scripts_if_installed(bundle: BundlePaths | None, enabled_modules: list[str]) -> bool:
    """Regenerate autostart scripts in place when autostart entry is already installed."""
    if not is_autostart_installed():
        return False
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)
    return True


def install_combine_autostart(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Install autostart (Task Scheduler on Windows, systemd kalitka.service on Linux) and start."""
    from core.orchestrator import stop_all_combine_processes

    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    tunnel = get_active_tunnel(state)
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        write_singbox_config(state, active, tunnel_mode=tunnel)
    _write_autostart_scripts(bundle, state, active)

    if IS_LINUX:
        if not shutil.which("systemctl"):
            return False, "systemd (systemctl) не найден в системе."
        unit_body = (
            "[Unit]\n"
            "Description=Kalitka DPI Bypass & Routing\n"
            "After=network-online.target systemd-resolved.service\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "KillMode=none\n"
            f"ExecStart=/bin/bash {shlex.quote(str(LINUX_BG_RUNNER_SH))}\n"
            f"ExecStop=/bin/bash {shlex.quote(str(LINUX_BG_STOP_SH))}\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        LINUX_SERVICE_UNIT.parent.mkdir(parents=True, exist_ok=True)
        LINUX_SERVICE_UNIT.write_text(unit_body, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10)
        en = subprocess.run(["systemctl", "enable", LINUX_SERVICE_NAME], capture_output=True, text=True, timeout=10)
        if en.returncode != 0:
            err = (en.stderr or en.stdout).strip()
            return False, f"Ошибка регистрации автозапуска {LINUX_SERVICE_NAME}: {err}"

        if "geo" in active:
            install_geo_updater_task()
        elif is_geo_updater_installed():
            remove_geo_updater_task()

        stop_all_combine_processes()
        st_res = subprocess.run(["systemctl", "restart", LINUX_SERVICE_NAME], capture_output=True, text=True,
                                timeout=45)
        if st_res.returncode != 0:
            err = (st_res.stderr or st_res.stdout).strip()
            return False, f"Автозапуск включён, но старт {LINUX_SERVICE_NAME} вернул ошибку: {err}"
        if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
            _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
            _configure_linux_tun_dns("kalitka-tun")
        return True, f"Автозапуск systemd '{LINUX_SERVICE_NAME}' установлен и запущен!"

    ps_register = (
        "$ErrorActionPreference = 'Stop';"
        "$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        f"$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '//B \"{LAUNCH_VBS}\"';"
        "$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId;"
        "$trigger.Delay = 'PT6S';"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero);"
        "$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest;"
        f"Register-ScheduledTask -TaskName '{AUTOSTART_TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_register],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=12,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip()
        logger.error("Failed to register combine autostart task: %s", err)
        return False, f"Ошибка регистрации задачи автозапуска: {err}"

    if "geo" in active:
        install_geo_updater_task()
    elif is_geo_updater_installed():
        remove_geo_updater_task()

    stop_all_combine_processes()
    subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
    if tunnel in ("warp", "geo", *COMBO_TUNNEL_MODES):
        _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
    else:
        time.sleep(2.0)
    return True, f"Автозапуск '{AUTOSTART_TASK_NAME}' установлен (скрытый режим, правильный порядок запуска) и запущен!"
