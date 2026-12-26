from __future__ import annotations

import logging
import re
import secrets
import socket
import subprocess
import time
from typing import TYPE_CHECKING

from config.settings import TG_PROXY_EXE, TG_PROXY_LOG_FILE, load_state, save_state
from core.platform_utils import IS_LINUX, IS_WINDOWS

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)


def _is_port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))
            return True
    except OSError:
        return False


def get_free_tg_port(start_port: int = 1443) -> int:
    for p in range(start_port, 65000):
        if _is_port_free(p):
            return p
    return 1443


def get_or_create_tg_secret() -> str:
    state = load_state()
    saved = str(state.get("tg_secret") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{32}", saved):
        return saved
    new_secret = secrets.token_hex(16)
    state["tg_secret"] = new_secret
    save_state(state)
    return new_secret


def get_tg_proxy_link(port: int, secret: str) -> str:
    return f"tg://proxy?server=127.0.0.1&port={port}&secret=dd{secret}"


def build_tg_proxy_args(state: dict, with_log_file: bool = False) -> list[str]:
    port = int(state.get("tg_port") or 1443)
    secret = str(state.get("tg_secret") or get_or_create_tg_secret())
    cf_domains = list(state.get("tg_cf_domains") or [])
    use_cf_prio = bool(state.get("tg_use_cf_priority"))

    args = [
        "--host", "127.0.0.1",
        "--port", str(port),
        "--secret", secret,
        "--no-h2",
        "--ws-connect-timeout", "2",
        "--dc-ip", "2:149.154.167.220",
        "--dc-ip", "4:149.154.167.220",
    ]
    for dom in cf_domains:
        args.extend(["--cf-domain", dom])
    if use_cf_prio and cf_domains:
        args.append("--cf-priority")
    if with_log_file:
        args.extend(["--log-file", str(TG_PROXY_LOG_FILE)])
    return args


def _find_working_cf_domains(console: Console | None = None) -> list[str]:
    domains: list[str] = []
    cmd = [str(TG_PROXY_EXE), "--check", "--default-domains", "--ws-connect-timeout", "2"]
    try:
        if console is not None:
            with console.status(
                    "[cyan]Прямой WS недоступен — проверяю резервные CF-домены Telegram (до 90 сек)...[/cyan]",
                    spinner="dots",
            ):
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=90,
                )
        else:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
            )

        for raw in (res.stdout + "\n" + res.stderr).splitlines():
            if "OK" in raw and not re.search(r"(?i)(FAIL|ERROR|WARN|timed out|refused)", raw):
                for m in re.finditer(r"(?<![\w.-])(?:[a-zA-Z0-9-]*[a-zA-Z][a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}(?![\w.-])",
                                     raw):
                    dom = re.sub(r"^kws\d*(-1)?\.", "", m.group(0).lower())
                    if dom.endswith((".rs", ".exe", "telegram.org", "github.com", "githubusercontent.com")):
                        continue
                    if dom not in domains:
                        domains.append(dom)
                        if console:
                            console.print(f"  [green][OK][/green] {dom}")
    except Exception as exc:
        logger.warning("tg-ws-proxy CF check failed: %s", exc)
    return domains[:5]


def configure_telegram_module(console: Console) -> tuple[bool, str]:
    """Pick fastest working tg-ws-proxy-rs settings (direct WS first, CF only as fallback)."""
    if not TG_PROXY_EXE.exists():
        return False, f"{TG_PROXY_EXE.name} не найден."

    state = load_state()
    secret = get_or_create_tg_secret()
    saved_port = int(state.get("tg_port") or 1443)

    # Stop our own running proxy first so reconfiguring keeps the saved port instead of bumping 1443 -> 1444
    if not _is_port_free(saved_port):
        try:
            from core.orchestrator import stop_app_processes

            stopped = stop_app_processes((TG_PROXY_EXE.name,), retries=1)
            if stopped:
                logger.info("Stopped existing tg-ws-proxy before reconfiguration: %s", stopped)
                time.sleep(0.3)
        except Exception as exc:
            logger.debug("Could not stop existing tg-ws-proxy: %s", exc)

    port = saved_port if _is_port_free(saved_port) else get_free_tg_port(1443)

    console.print("[cyan][*] Проверяю прямой WebSocket-маршрут до Telegram (DC2 / DC4)...[/cyan]")
    direct_cmd = [
        str(TG_PROXY_EXE),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--secret", secret,
        "--no-h2",
        "--ws-connect-timeout", "2",
        "--dc-ip", "2:149.154.167.220",
        "--dc-ip", "4:149.154.167.220",
        "--check-listener",
    ]
    direct_ok = False
    try:
        res = subprocess.run(direct_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25)
        direct_ok = res.returncode == 0
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("tg-ws-proxy direct check failed: %s", exc)

    if direct_ok:
        state["tg_port"] = port
        state["tg_secret"] = secret
        state["tg_cf_domains"] = []
        state["tg_use_cf_priority"] = False
        save_state(state)
        logger.info("Telegram direct WS OK on port %d", port)
        return True, f"Прямой WebSocket работает (127.0.0.1:{port})."

    cf_domains = _find_working_cf_domains(console=console)
    state["tg_port"] = port
    state["tg_secret"] = secret
    state["tg_cf_domains"] = cf_domains
    state["tg_use_cf_priority"] = bool(cf_domains)
    save_state(state)

    if cf_domains:
        return True, f"Настроен маршрут через CF ({', '.join(cf_domains[:3])}) на порту {port}."

    return False, "Не удалось пробить Telegram ни напрямую по WS, ни через публичные CF-домены."


def check_tg_proxy_alive(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5):
            return True
    except OSError:
        return False


def ensure_tg_proxy_running(state: dict) -> tuple[bool, str]:
    """Ensure tg-ws-proxy is actually running and accepting connections on 127.0.0.1:port."""
    port = int(state.get("tg_port") or 1443)
    if check_tg_proxy_alive(port):
        return True, f"tg-ws-proxy уже запущен на 127.0.0.1:{port}."

    if not TG_PROXY_EXE.exists():
        return False, f"{TG_PROXY_EXE.name} не найден."

    cmd = [str(TG_PROXY_EXE)] + build_tg_proxy_args(state, with_log_file=True)
    logger.info("Launching background tg-ws-proxy: %s", cmd)
    creationflags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS",
                                                                          0)) if IS_WINDOWS else 0
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL if IS_LINUX else None,
            stdout=subprocess.DEVNULL if IS_LINUX else None,
            stderr=subprocess.DEVNULL if IS_LINUX else None,
            creationflags=creationflags,
            start_new_session=IS_LINUX,
            close_fds=True,
        )
    except Exception as exc:
        logger.exception("Failed to launch %s: %s", TG_PROXY_EXE.name, exc)
        return False, f"Ошибка запуска {TG_PROXY_EXE.name}: {exc}"

    deadline = time.perf_counter() + 5.0
    while time.perf_counter() < deadline:
        if check_tg_proxy_alive(port):
            return True, f"tg-ws-proxy запущен в фоне на 127.0.0.1:{port} (PID {proc.pid})."
        if proc.poll() is not None:
            return False, f"{TG_PROXY_EXE.name} завершился сразу (код {proc.returncode}). Проверьте {TG_PROXY_LOG_FILE}."
        time.sleep(0.25)

    return False, f"Порт 127.0.0.1:{port} не открылся за 5 сек. Проверьте {TG_PROXY_LOG_FILE}."
