from __future__ import annotations

import errno
import json
import logging
import re
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from config.settings import (
    APP_DIR,
    BIN_DIR,
    BUNDLE_COMMIT_API,
    BUNDLE_DIR,
    BUNDLE_ZIP_URL,
    DENO_API_URL,
    DENO_EXE,
    DENO_ZIP_URL,
    LOCAL_DOMAINS_DISCORD,
    LOCAL_DOMAINS_WARP,
    LOCAL_DOMAINS_YOUTUBE,
    LOCAL_DOMAINS_YOUTUBE_LEGACY,
    LOCAL_GEOSITE_WARP,
    LOCAL_STRATEGIES_FILE,
    RULESETS_DIR,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_FILE,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_GEOSITE_WARP,
    RUNTIME_STRATEGIES_FILE,
    SINGBOX_API_URL,
    SINGBOX_EXE,
    TG_PROXY_API_URL,
    TG_PROXY_EXE,
    TG_PROXY_ZIP_URL,
    USQUE_API_URL,
    USQUE_EXE,
    ensure_app_dirs,
    load_state,
    save_state,
)

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)


@dataclass
class BundlePaths:
    root_dir: Path
    winws2_exe: Path
    lua_lib: Path
    lua_antidpi: Path
    lua_auto: Path
    cygwin_bash: Path | None
    blockcheck2_sh: Path | None


def _get_app_tmp_dir(prefix: str) -> Path:
    base_tmp = APP_DIR / "_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base_tmp)))


def _cleanup_app_tmp(tmp_dir: Path) -> None:
    shutil.rmtree(tmp_dir, ignore_errors=True)
    base_tmp = APP_DIR / "_tmp"
    try:
        if base_tmp.exists() and not any(base_tmp.iterdir()):
            base_tmp.rmdir()
    except Exception:
        pass


def _stream_download_with_progress(
        url: str,
        dest_path: Path,
        description: str,
        console: Console | None = None,
) -> None:
    with httpx.Client(timeout=120.0, trust_env=False, follow_redirects=True) as client:
        with client.stream("GET", url) as stream:
            stream.raise_for_status()
            total_header = stream.headers.get("Content-Length")
            total_bytes = int(total_header) if (total_header and total_header.isdigit()) else None

            progress = Progress(
                SpinnerColumn(),
                TextColumn("[cyan]{task.description}"),
                BarColumn(bar_width=28),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=console,
                transient=True,
            )
            with progress:
                task_id = progress.add_task(description, total=total_bytes)
                with dest_path.open("wb") as f:
                    for chunk in stream.iter_bytes(chunk_size=65536):
                        f.write(chunk)
                        progress.update(task_id, advance=len(chunk))


def _sync_single_file(src: Path, dst: Path) -> None:
    if src.exists():
        if not dst.exists() or src.stat().st_mtime > dst.stat().st_mtime:
            shutil.copy2(src, dst)
            logger.info("Synced %s -> %s", src.name, dst)


def discover_bundle_paths() -> BundlePaths | None:
    if not BUNDLE_DIR.exists():
        return None

    winws2_candidates = list(BUNDLE_DIR.rglob("winws2.exe"))
    standalone_exe: Path | None = None
    for cand in winws2_candidates:
        if (cand.parent / "cygwin1.dll").exists():
            standalone_exe = cand
            break
    if standalone_exe is None and winws2_candidates:
        for cand in winws2_candidates:
            if "blockcheck" not in [p.lower() for p in cand.parts]:
                standalone_exe = cand
                break
    if standalone_exe is None:
        logger.error("winws2.exe not found inside %s", BUNDLE_DIR)
        return None

    def _find_lua(filename: str) -> Path | None:
        matches = list(BUNDLE_DIR.rglob(filename))
        if not matches:
            return None
        matches.sort(key=lambda p: (0 if "zapret2" in str(p).lower() else 1, len(str(p))))
        return matches[0]

    lua_lib = _find_lua("zapret-lib.lua")
    lua_antidpi = _find_lua("zapret-antidpi.lua")
    lua_auto = _find_lua("zapret-auto.lua")
    if not (lua_lib and lua_antidpi and lua_auto):
        return None

    bash_matches = [p for p in BUNDLE_DIR.rglob("bash.exe") if "cygwin" in str(p).lower()]
    bc2_matches = list(BUNDLE_DIR.rglob("blockcheck2.sh"))

    return BundlePaths(
        root_dir=BUNDLE_DIR,
        winws2_exe=standalone_exe,
        lua_lib=lua_lib,
        lua_antidpi=lua_antidpi,
        lua_auto=lua_auto,
        cygwin_bash=bash_matches[0] if bash_matches else None,
        blockcheck2_sh=bc2_matches[0] if bc2_matches else None,
    )


def sync_runtime_configs() -> tuple[bool, str]:
    ensure_app_dirs()
    state = load_state()

    yt_src = LOCAL_DOMAINS_YOUTUBE if LOCAL_DOMAINS_YOUTUBE.exists() else LOCAL_DOMAINS_YOUTUBE_LEGACY
    if yt_src.exists():
        _sync_single_file(yt_src, RUNTIME_DOMAINS_YOUTUBE)
        _sync_single_file(yt_src, RUNTIME_DOMAINS_FILE)

    _sync_single_file(LOCAL_DOMAINS_DISCORD, RUNTIME_DOMAINS_DISCORD)
    _sync_single_file(LOCAL_DOMAINS_WARP, RUNTIME_DOMAINS_WARP)
    _sync_single_file(LOCAL_GEOSITE_WARP, RUNTIME_GEOSITE_WARP)
    _sync_single_file(LOCAL_STRATEGIES_FILE, RUNTIME_STRATEGIES_FILE)

    remote_base = (state.get("remote_config_base_url") or "").strip().rstrip("/")
    if not remote_base:
        return True, "Используются локальные актуальные конфиги и списки доменов."

    try:
        with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=True) as client:
            strat_resp = client.get(f"{remote_base}/strategies.json")
            if strat_resp.status_code == 200:
                parsed = json.loads(strat_resp.text)
                if "strategies" in parsed and isinstance(parsed["strategies"], list):
                    RUNTIME_STRATEGIES_FILE.write_text(strat_resp.text, encoding="utf-8")
                    state["strategies_version"] = str(parsed.get("version", ""))
            for fname, target in (
                    ("domains_youtube.txt", RUNTIME_DOMAINS_YOUTUBE),
                    ("domains_discord.txt", RUNTIME_DOMAINS_DISCORD),
                    ("domains_warp.txt", RUNTIME_DOMAINS_WARP),
                    ("geosite_warp.json", RUNTIME_GEOSITE_WARP),
            ):
                r = client.get(f"{remote_base}/{fname}")
                if r.status_code == 200 and r.text.strip():
                    target.write_text(r.text, encoding="utf-8")
        if RUNTIME_DOMAINS_YOUTUBE.exists():
            shutil.copy2(RUNTIME_DOMAINS_YOUTUBE, RUNTIME_DOMAINS_FILE)
        save_state(state)
        return True, "Стратегии и списки доменов обновлены с удалённого источника."
    except Exception as exc:
        logger.warning("Remote config sync failed: %s", exc)
        return False, f"Удалённое обновление конфигов не удалось ({exc}); оставлены локальные."


def check_and_update_bundle(
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, BundlePaths | None]:
    ensure_app_dirs()
    state = load_state()
    current_sha = state.get("bundle_commit", "")
    existing_paths = discover_bundle_paths()

    latest_sha = ""
    try:
        with httpx.Client(
                timeout=10.0,
                trust_env=False,
                headers={"User-Agent": "yt-zapret2-updater"},
                follow_redirects=True,
        ) as client:
            resp = client.get(BUNDLE_COMMIT_API)
            if resp.status_code == 200:
                latest_sha = str(resp.json().get("sha", ""))
    except Exception as exc:
        logger.warning("Failed to check bol-van/zapret-win-bundle commit: %s", exc)

    need_download = force or (existing_paths is None) or (bool(latest_sha) and latest_sha != current_sha)
    if not need_download:
        return True, f"Движок zapret2 актуален ({current_sha[:7] or 'local'}).", existing_paths

    tmp_dir = _get_app_tmp_dir("bundle_")
    zip_path = tmp_dir / "bundle.zip"
    extract_dir = tmp_dir / "extracted"

    try:
        _stream_download_with_progress(BUNDLE_ZIP_URL, zip_path, "Скачиваю zapret-win-bundle", console)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        subfolders = [p for p in extract_dir.iterdir() if p.is_dir()]
        source_root = subfolders[0] if len(subfolders) == 1 else extract_dir

        if BUNDLE_DIR.exists():
            shutil.rmtree(BUNDLE_DIR)
        shutil.move(str(source_root), str(BUNDLE_DIR))

        paths = discover_bundle_paths()
        if paths is None:
            raise RuntimeError("Скачанный архив не содержит winws2.exe и обязательных Lua-модулей.")

        if latest_sha:
            state["bundle_commit"] = latest_sha
            save_state(state)

        return True, f"Движок zapret2 обновлён ({latest_sha[:7] if latest_sha else 'master'}).", paths
    except OSError as exc:
        logger.exception("Bundle download/install OS error: %s", exc)
        av_hint = ""
        if exc.errno in (errno.EINVAL, errno.EACCES, errno.ENOENT):
            av_hint = f" Файл заблокирован антивирусом/Защитником! Добавьте {APP_DIR} в исключения."
        if existing_paths is not None:
            return False, f"Ошибка обновления zapret2 ({exc}).{av_hint}", existing_paths
        return False, f"Ошибка загрузки zapret-win-bundle ({exc}).{av_hint}", None
    except Exception as exc:
        logger.exception("Bundle download/install failed: %s", exc)
        if existing_paths is not None:
            return False, f"Ошибка обновления zapret2 ({exc}), используется локальная версия.", existing_paths
        return False, f"Критическая ошибка загрузки zapret-win-bundle: {exc}", None
    finally:
        _cleanup_app_tmp(tmp_dir)


def _update_github_zip_exe(
        label: str,
        api_url: str,
        asset_regex: str,
        exe_name: str,
        dest_exe: Path,
        state_key: str,
        fallback_url: str = "",
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, Path | None]:
    ensure_app_dirs()
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    current_ver = state.get(state_key, "")
    latest_ver = ""
    download_url = fallback_url

    try:
        with httpx.Client(
                timeout=10.0,
                trust_env=False,
                headers={"User-Agent": "yt-zapret2-combine-updater"},
                follow_redirects=True,
        ) as client:
            resp = client.get(api_url)
            if resp.status_code == 200:
                data = resp.json()
                latest_ver = str(data.get("tag_name", ""))
                for asset in data.get("assets", []):
                    aname = str(asset.get("name", ""))
                    if re.search(asset_regex, aname, re.IGNORECASE):
                        download_url = str(asset.get("browser_download_url") or download_url)
                        break
    except Exception as exc:
        logger.warning("Failed to check %s version: %s", label, exc)

    need_download = force or (not dest_exe.exists()) or (bool(latest_ver) and latest_ver != current_ver)
    if not need_download:
        return True, f"{label} актуален ({current_ver or 'local'}).", dest_exe

    if not download_url:
        if dest_exe.exists():
            return False, f"Не найден релиз {label}; используется локальная версия.", dest_exe
        return False, f"Не удалось получить ссылку на {label}.", None

    tmp_dir = _get_app_tmp_dir(f"{exe_name.replace('.exe', '')}_")
    zip_path = tmp_dir / "pkg.zip"
    extract_dir = tmp_dir / "extracted"

    try:
        _stream_download_with_progress(download_url, zip_path, f"Скачиваю {label} ({latest_ver or 'latest'})", console)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        found = next(extract_dir.rglob(exe_name), None)
        if not found:
            raise RuntimeError(f"В архиве не найден {exe_name}")

        shutil.copy2(found, dest_exe)
        if latest_ver:
            state[state_key] = latest_ver
            save_state(state)

        return True, f"{label} обновлён ({latest_ver or 'latest'}).", dest_exe
    except Exception as exc:
        logger.exception("%s download failed: %s", label, exc)
        if dest_exe.exists():
            return False, f"Ошибка обновления {label} ({exc}), используется локальная версия.", dest_exe
        return False, f"Не удалось скачать {label} ({exc}).", None
    finally:
        _cleanup_app_tmp(tmp_dir)


def check_and_update_deno(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    return _update_github_zip_exe(
        label="JS-рантайм Deno",
        api_url=DENO_API_URL,
        asset_regex=r"^deno-x86_64-pc-windows-msvc\.zip$",
        exe_name="deno.exe",
        dest_exe=DENO_EXE,
        state_key="deno_version",
        fallback_url=DENO_ZIP_URL,
        force=force,
        console=console,
    )


def check_and_update_tg_proxy(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    return _update_github_zip_exe(
        label="tg-ws-proxy-rs",
        api_url=TG_PROXY_API_URL,
        asset_regex=r"x86_64-pc-windows-gnu\.zip$",
        exe_name="tg-ws-proxy.exe",
        dest_exe=TG_PROXY_EXE,
        state_key="tg_proxy_version",
        fallback_url=TG_PROXY_ZIP_URL,
        force=force,
        console=console,
    )


def check_and_update_usque(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    return _update_github_zip_exe(
        label="usque (WARP MASQUE)",
        api_url=USQUE_API_URL,
        asset_regex=r"windows.*amd64.*\.zip$",
        exe_name="usque.exe",
        dest_exe=USQUE_EXE,
        state_key="usque_version",
        force=force,
        console=console,
    )


def check_and_update_singbox(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    return _update_github_zip_exe(
        label="sing-box",
        api_url=SINGBOX_API_URL,
        asset_regex=r"windows-amd64\.zip$",
        exe_name="sing-box.exe",
        dest_exe=SINGBOX_EXE,
        state_key="singbox_version",
        force=force,
        console=console,
    )


def load_geosite_catalog() -> list[dict]:
    path = RUNTIME_GEOSITE_WARP if RUNTIME_GEOSITE_WARP.exists() else LOCAL_GEOSITE_WARP
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return list(data.get("categories", []))
    except Exception as exc:
        logger.warning("Failed to load geosite_warp.json: %s", exc)
        return []


def download_selected_rulesets(
        category_ids: list[str],
        force: bool = False,
        console: Console | None = None,
) -> tuple[dict[str, Path], list[str]]:
    """Pre-download selected binary .srs rule-sets locally so sing-box starts fast and offline-safe."""
    ensure_app_dirs()
    catalog = {item["id"]: item for item in load_geosite_catalog()}
    local_map: dict[str, Path] = {}
    warnings: list[str] = []

    for cid in category_ids:
        item = catalog.get(cid)
        if not item:
            continue
        url = str(item.get("url", ""))
        if not url:
            continue
        dest = RULESETS_DIR / f"{cid}.srs"
        if dest.exists() and not force and dest.stat().st_size > 32:
            local_map[cid] = dest
            continue
        try:
            _stream_download_with_progress(url, dest, f"Загрузка rule-set: {cid}.srs", console)
            local_map[cid] = dest
            logger.info("Downloaded rule-set %s -> %s", cid, dest)
        except Exception as exc:
            logger.warning("Failed to download rule-set %s: %s", cid, exc)
            if dest.exists() and dest.stat().st_size > 32:
                local_map[cid] = dest
                warnings.append(f"{cid}.srs: ошибка обновления, используется локальная копия.")
            else:
                warnings.append(f"{cid}.srs: не удалось скачать ({exc}).")

    return local_map, warnings
