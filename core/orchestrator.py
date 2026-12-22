from __future__ import annotations

import logging
import socket
import subprocess
import time
from pathlib import Path

import psutil

from config.settings import (
    APP_DIR,
    AUTOSTART_TASK_NAME,
    BG_RUNNER_PS1,
    LAUNCH_VBS,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_YOUTUBE,
    SINGBOX_CONFIG_FILE,
    SINGBOX_EXE,
    TG_PROXY_EXE,
    USQUE_EXE,
    USQUE_LOG_FILE,
    WARP_CONFIG_FILE,
    load_state,
)
from core.engine import Winws2Engine, build_winws2_args
from core.updater import BundlePaths, discover_bundle_paths
from modules.discord import build_discord_raw_args
from modules.router_singbox import write_singbox_config
from modules.telegram import build_tg_proxy_args, check_tg_proxy_alive, ensure_tg_proxy_running
from modules.warp import build_usque_args
from modules.youtube import build_youtube_raw_args

logger = logging.getLogger(__name__)

OUR_BINARIES = ("winws2.exe", "tg-ws-proxy.exe", "usque.exe", "sing-box.exe")


def _is_our_proc(proc: psutil.Process) -> bool:
    try:
        exe = proc.exe()
        if not exe:
            return False
        app_root = str(APP_DIR.resolve()).lower().rstrip("\\/")
        return str(Path(exe).resolve()).lower().startswith(app_root + "\\")
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def get_combine_status() -> dict[str, list[int]]:
    running: dict[str, list[int]] = {name: [] for name in OUR_BINARIES}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in running and _is_our_proc(proc):
                running[name].append(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return running


def is_any_combine_running() -> bool:
    st = get_combine_status()
    return any(pids for pids in st.values())


def is_adapter_present(adapter_name: str = "kalitka-tun") -> bool:
    escaped = adapter_name.replace("'", "''")
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             f"if (Get-NetAdapter -Name '{escaped}' -ErrorAction SilentlyContinue) {{ 'YES' }} else {{ 'NO' }}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        return res.stdout.strip().upper() == "YES"
    except Exception:
        return False


def is_adapter_up(adapter_name: str = "kalitka-tun") -> bool:
    escaped = adapter_name.replace("'", "''")
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             f"(Get-NetAdapter -Name '{escaped}' -ErrorAction SilentlyContinue).Status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        return res.stdout.strip().lower() == "up"
    except Exception:
        return False


def _wait_adapter_gone(adapter_name: str = "kalitka-tun", timeout_sec: float = 8.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        if not is_adapter_present(adapter_name):
            return True
        time.sleep(0.35)
    return not is_adapter_present(adapter_name)


def _wait_adapter_up(adapter_name: str = "kalitka-tun", timeout_sec: float = 25.0) -> tuple[bool, float]:
    """Poll until the TUN adapter actually exists and reaches Status == 'Up'."""
    t0 = time.perf_counter()
    deadline = t0 + timeout_sec
    while time.perf_counter() < deadline:
        if is_adapter_up(adapter_name):
            return True, time.perf_counter() - t0
        time.sleep(0.4)
    return False, time.perf_counter() - t0


def _stop_targets(targets: tuple[str, ...]) -> list[str]:
    stopped: list[str] = []
    for target in targets:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                if (proc.info.get("name") or "").lower() == target and _is_our_proc(proc):
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except psutil.TimeoutExpired:
                        proc.kill()
                    stopped.append(f"Остановлен {target} (PID {proc.info['pid']})")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    return stopped


def stop_all_combine_processes() -> list[str]:
    stopped = _stop_targets(("sing-box.exe", "usque.exe", "tg-ws-proxy.exe", "winws2.exe"))
    if any("sing-box.exe" in s for s in stopped):
        _wait_adapter_gone("kalitka-tun", timeout_sec=6.0)
    return stopped


def _flush_dns_cache() -> None:
    try:
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)
    except Exception:
        pass


def is_youtube_running() -> bool:
    return bool(get_combine_status().get("winws2.exe"))


def is_telegram_proxy_running() -> bool:
    state = load_state()
    port = int(state.get("tg_port") or 1443)
    return bool(get_combine_status().get("tg-ws-proxy.exe")) and check_tg_proxy_alive(port)


def is_warp_running() -> tuple[bool, bool, bool]:
    """Return (usque_alive, singbox_alive, kalitka_tun_up)."""
    st = get_combine_status()
    return bool(st.get("usque.exe")), bool(st.get("sing-box.exe")), is_adapter_up("kalitka-tun")


def is_warp_fully_up() -> bool:
    u_alive, sb_alive, tun_up = is_warp_running()
    return u_alive and sb_alive and tun_up


def stop_youtube_only() -> list[str]:
    logger.info("Stopping YouTube (winws2.exe)...")
    return _stop_targets(("winws2.exe",))


def start_youtube_only(bundle: BundlePaths | None = None) -> tuple[bool, str]:
    if is_youtube_running():
        return True, "YouTube (winws2.exe) уже запущен."

    bundle = bundle or discover_bundle_paths()
    if bundle is None:
        return False, "Движок winws2.exe не найден. Запустите «Быструю настройку» или обновите движки."

    state = load_state()
    raw_args = build_combined_winws2_raw_args(state, ["youtube"])
    if not raw_args:
        return False, "Стратегия для YouTube ещё не подобрана. Запустите «Быструю настройку»."

    winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    try:
        subprocess.Popen(
            [str(bundle.winws2_exe)] + winws_args,
            cwd=str(bundle.winws2_exe.parent),
            creationflags=flags,
            close_fds=True,
        )
    except Exception as exc:
        logger.exception("Failed to start winws2.exe: %s", exc)
        return False, f"Не удалось запустить winws2.exe: {exc}"

    time.sleep(0.9)
    if is_youtube_running():
        return True, "YouTube (winws2.exe) успешно запущен."
    return False, "winws2.exe не удержался в памяти. Проверьте Smart App Control, Защитник Windows или конкурентов WinDivert."


def stop_telegram_only() -> list[str]:
    logger.info("Stopping Telegram proxy (tg-ws-proxy.exe)...")
    return _stop_targets(("tg-ws-proxy.exe",))


def start_telegram_only() -> tuple[bool, str]:
    if not TG_PROXY_EXE.exists():
        return False, "tg-ws-proxy.exe не найден. Запустите «Быструю настройку» или обновите движки."
    state = load_state()
    return ensure_tg_proxy_running(state)


def stop_warp_only() -> list[str]:
    """Stop ONLY sing-box.exe + usque.exe, wait for Wintun removal, and flush FakeIP DNS cache."""
    logger.info("Stopping WARP only (sing-box + usque)...")
    stopped = _stop_targets(("sing-box.exe", "usque.exe"))
    if _wait_adapter_gone("kalitka-tun", timeout_sec=8.0):
        logger.debug("kalitka-tun removed cleanly.")
    else:
        logger.warning("kalitka-tun still present after 8s wait.")
    _flush_dns_cache()
    stopped.append("Кэш DNS (включая FakeIP) очищен (ipconfig /flushdns).")
    return stopped


def _wait_local_port(port: int, timeout_sec: float = 5.0) -> bool:
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def start_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    """Start ONLY usque.exe -> sing-box.exe in detached background and verify kalitka-tun comes Up."""
    if not USQUE_EXE.exists():
        return False, "usque.exe не найден. Запустите «Быструю настройку» или обновите движки."
    if not SINGBOX_EXE.exists():
        return False, "sing-box.exe не найден. Запустите «Быструю настройку» или обновите движки."
    if not WARP_CONFIG_FILE.exists():
        return False, "Не найден warp_config.json. Сначала выполните настройку WARP."

    state = load_state()
    modules = [m for m in (enabled_modules or state.get("enabled_modules") or ["warp"]) if m != "discord"]
    if "warp" not in modules:
        modules.append("warp")

    if is_warp_fully_up():
        return True, "WARP (usque + sing-box TUN) уже запущен и работает."

    _stop_targets(("sing-box.exe", "usque.exe"))
    if is_adapter_present("kalitka-tun"):
        logger.info("Waiting for stale kalitka-tun adapter to be released by Wintun...")
        _wait_adapter_gone("kalitka-tun", timeout_sec=8.0)
    _flush_dns_cache()

    cfg_path = write_singbox_config(state, modules)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)

    usque_cmd = [str(USQUE_EXE)] + build_usque_args(state)
    logger.info("Starting WARP usque: %s", usque_cmd)
    with USQUE_LOG_FILE.open("w", encoding="utf-8") as lf:
        subprocess.Popen(usque_cmd, stdout=lf, stderr=subprocess.STDOUT, creationflags=flags, close_fds=True)

    warp_port = int(state.get("warp_socks_port") or 1080)
    if not _wait_local_port(warp_port, timeout_sec=5.0):
        _stop_targets(("usque.exe",))
        return False, f"usque.exe не открыл локальный SOCKS5 порт {warp_port}. Проверьте {USQUE_LOG_FILE}."

    time.sleep(0.4)
    sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
    logger.info("Starting WARP sing-box: %s", sb_cmd)
    sb_proc = subprocess.Popen(sb_cmd, creationflags=flags, close_fds=True)

    up, elapsed = _wait_adapter_up("kalitka-tun", timeout_sec=25.0)
    if up:
        logger.info("kalitka-tun came Up in %.2fs", elapsed)
        return True, f"WARP (usque + sing-box kalitka-tun) успешно запущен ({elapsed:.1f} с)."

    if sb_proc.poll() is not None:
        return False, f"sing-box.exe завершился с кодом {sb_proc.returncode}. Проверьте лог singbox.log."
    return False, "sing-box запущен, но интерфейс kalitka-tun не появился/не стал Up за 25 сек. Проверьте лог singbox.log."


def restart_warp_only(enabled_modules: list[str] | None = None) -> tuple[bool, str]:
    stop_warp_only()
    return start_warp_only(enabled_modules)


def is_autostart_installed() -> bool:
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", AUTOSTART_TASK_NAME],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=6,
        )
        return res.returncode == 0
    except Exception:
        return False


def remove_combine_autostart() -> str:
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


def build_combined_winws2_raw_args(state: dict, enabled_modules: list[str]) -> list[str]:
    blocks: list[str] = []
    if "youtube" in enabled_modules:
        yt_block = build_youtube_raw_args(state, RUNTIME_DOMAINS_YOUTUBE)
        if yt_block:
            blocks.append(yt_block)
    # Discord temporarily disabled
    # if "discord" in enabled_modules:
    #     preferred_tcp = state.get("custom_tcp_args") or None
    #     dc_block = build_discord_raw_args(RUNTIME_DOMAINS_DISCORD, preferred_tcp_args=preferred_tcp)
    #     if dc_block:
    #         blocks.append(dc_block)

    combined: list[str] = []
    for idx, blk in enumerate(blocks):
        if idx > 0:
            combined.append("--new")
        combined.extend(blk)
    return combined


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def _write_autostart_scripts(bundle: BundlePaths | None, state: dict, enabled_modules: list[str]) -> None:
    """Generate pure-ASCII bg-runner.ps1 and launch-hidden.vbs with exact ordered startup."""
    active = [m for m in enabled_modules if m != "discord"]
    lines: list[str] = [
        '$ErrorActionPreference = "SilentlyContinue"',
        f'$AppDir = {_ps_quote(str(APP_DIR))}',
    ]

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            winws_args = build_winws2_args(bundle, RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args)
            ps_args = ", ".join(_ps_quote(a) for a in winws_args)
            lines.extend([
                f'$winwsExe = {_ps_quote(str(bundle.winws2_exe))}',
                f'$winwsDir = {_ps_quote(str(bundle.winws2_exe.parent))}',
                f'$winwsArgs = @({ps_args})',
                'Start-Process -FilePath $winwsExe -WorkingDirectory $winwsDir -ArgumentList ($winwsArgs | ForEach-Object { if ($_ -match " ") { "`"$_`"" } else { $_ } }) -WindowStyle Hidden',
                'Start-Sleep -Milliseconds 900',
            ])

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_args = build_tg_proxy_args(state, with_log_file=True)
        ps_tg = ", ".join(_ps_quote(a) for a in tg_args)
        lines.extend([
            f'$tgExe = {_ps_quote(str(TG_PROXY_EXE))}',
            f'$tgArgs = @({ps_tg})',
            'Start-Process -FilePath $tgExe -ArgumentList ($tgArgs | ForEach-Object { if ($_ -match " ") { "`"$_`"" } else { $_ } }) -WindowStyle Hidden',
        ])

    if "warp" in active and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_args = build_usque_args(state)
        ps_usque = ", ".join(_ps_quote(a) for a in usque_args)
        warp_port = int(state.get("warp_socks_port") or 1080)
        lines.extend([
            f'$usqueExe = {_ps_quote(str(USQUE_EXE))}',
            f'$usqueArgs = @({ps_usque})',
            'Start-Process -FilePath $usqueExe -ArgumentList ($usqueArgs | ForEach-Object { if ($_ -match " ") { "`"$_`"" } else { $_ } }) -WindowStyle Hidden',
            'for ($i = 0; $i -lt 20; $i++) {',
            f'  try {{ $c = New-Object Net.Sockets.TcpClient("127.0.0.1", {warp_port}); $c.Close(); break }} catch {{ Start-Sleep -Milliseconds 250 }}',
            '}',
            'Start-Sleep -Milliseconds 500',
        ])
        if SINGBOX_EXE.exists():
            write_singbox_config(state, active)
            lines.extend([
                f'$sbExe = {_ps_quote(str(SINGBOX_EXE))}',
                f'$sbCfg = {_ps_quote(str(SINGBOX_CONFIG_FILE))}',
                'Start-Process -FilePath $sbExe -ArgumentList @("run", "-c", "`"$sbCfg`"") -WindowStyle Hidden',
            ])

    BG_RUNNER_PS1.write_text("\r\n".join(lines) + "\r\n", encoding="ascii")

    vbs_code = (
        'Set fso = CreateObject("Scripting.FileSystemObject")\r\n'
        'ps1 = fso.GetParentFolderName(WScript.ScriptFullName) & "\\bg-runner.ps1"\r\n'
        'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False\r\n'
    )
    LAUNCH_VBS.write_text(vbs_code, encoding="ascii")


def install_combine_autostart(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Create a single elevated Task Scheduler entry running ordered hidden startup after logon."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    if "warp" in active:
        write_singbox_config(state, active)
    _write_autostart_scripts(bundle, state, active)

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

    stop_all_combine_processes()
    subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
    if "warp" in active:
        _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
    else:
        time.sleep(2.0)
    return True, f"Автозапуск '{AUTOSTART_TASK_NAME}' установлен (скрытый режим, правильный порядок запуска) и запущен!"


def start_combine_detached(bundle: BundlePaths | None, enabled_modules: list[str]) -> None:
    """Start all selected modules detached in background without Task Scheduler."""
    active = [m for m in enabled_modules if m != "discord"]
    if "youtube" in active:
        start_youtube_only(bundle)
    if "telegram" in active:
        start_telegram_only()
    if "warp" in active:
        start_warp_only(active)


def restart_combine_in_background(bundle: BundlePaths | None, enabled_modules: list[str]) -> tuple[bool, str]:
    """Flush DNS, stop stale combine processes, and cleanly restart all enabled modules in background."""
    active = [m for m in enabled_modules if m != "discord"]
    logger.info("Restarting combine in background for modules: %s", active)
    _flush_dns_cache()
    stop_all_combine_processes()

    state = load_state()
    if "warp" in active:
        write_singbox_config(state, active)

    if is_autostart_installed():
        _write_autostart_scripts(bundle, state, active)
        subprocess.Popen(["wscript.exe", "//B", str(LAUNCH_VBS)])
        if "warp" in active:
            _wait_adapter_up("kalitka-tun", timeout_sec=20.0)
        else:
            time.sleep(2.5)
    else:
        start_combine_detached(bundle, active)

    status = get_combine_status()
    started = [name for name, pids in status.items() if pids]
    if started:
        return True, f"Kalitka перезапущена ({', '.join(started)})."
    return False, "Не удалось запустить процессы Kalitka. Проверьте логи диагностики."


def start_combine_foreground(bundle: BundlePaths | None, enabled_modules: list[str]) -> list[subprocess.Popen]:
    """Start all selected modules attached to the current session in proper order."""
    active = [m for m in enabled_modules if m != "discord"]
    state = load_state()
    procs: list[subprocess.Popen] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    if "youtube" in active and bundle is not None:
        raw_args = build_combined_winws2_raw_args(state, active)
        if raw_args:
            eng = Winws2Engine(bundle)
            eng.start(RUNTIME_DOMAINS_YOUTUBE, raw_args=raw_args, enable_debug_log=True)
            if eng.process:
                procs.append(eng.process)
            time.sleep(0.8)

    if "telegram" in active and TG_PROXY_EXE.exists():
        tg_cmd = [str(TG_PROXY_EXE)] + build_tg_proxy_args(state, with_log_file=True)
        logger.info("Starting tg-ws-proxy: %s", tg_cmd)
        procs.append(subprocess.Popen(tg_cmd, creationflags=creationflags))

    if "warp" in active and USQUE_EXE.exists() and WARP_CONFIG_FILE.exists():
        usque_cmd = [str(USQUE_EXE)] + build_usque_args(state)
        logger.info("Starting usque: %s", usque_cmd)
        lf = USQUE_LOG_FILE.open("w", encoding="utf-8")
        procs.append(subprocess.Popen(usque_cmd, stdout=lf, stderr=subprocess.STDOUT, creationflags=creationflags))
        _wait_local_port(int(state.get("warp_socks_port") or 1080), timeout_sec=5.0)
        if SINGBOX_EXE.exists():
            cfg_path = write_singbox_config(state, active)
            sb_cmd = [str(SINGBOX_EXE), "run", "-c", str(cfg_path)]
            logger.info("Starting sing-box: %s", sb_cmd)
            procs.append(subprocess.Popen(sb_cmd, creationflags=creationflags))

    return procs
