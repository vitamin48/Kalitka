from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import shutil
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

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
    ITDOG_GEOBLOCK_SRS_URL,
    ITDOG_GOOGLE_AI_SRS_URL,
    LOCAL_DOMAINS_DISCORD,
    LOCAL_DOMAINS_GEO,
    LOCAL_DOMAINS_WARP,
    LOCAL_DOMAINS_YOUTUBE,
    LOCAL_GEOSITE_WARP,
    LOCAL_STRATEGIES_FILE,
    NFQWS2_EXE,
    RULESETS_DIR,
    RUNTIME_DOMAINS_DISCORD,
    RUNTIME_DOMAINS_GEO,
    RUNTIME_DOMAINS_WARP,
    RUNTIME_DOMAINS_YOUTUBE,
    RUNTIME_GEOSITE_WARP,
    RUNTIME_STRATEGIES_FILE,
    RU_GEOIP_SRS_URL,
    RU_GEOSITE_SRS_URL,
    SINGBOX_API_URL,
    SINGBOX_EXE,
    TG_PROXY_API_URL,
    TG_PROXY_EXE,
    TG_PROXY_ZIP_URL,
    UPDATE_CACHE_FILE,
    USQUE_API_URL,
    USQUE_EXE,
    ZAPRET2_API_URL,
    ensure_app_dirs,
    load_state,
    save_state,
)
from core.platform_utils import IS_LINUX, IS_WINDOWS, get_normalized_arch

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)

UPDATE_CHECK_TTL_SEC = 6 * 3600  # 6 hours cache for GitHub API version checks
GEO_RULESET_TTL_SEC = 24 * 3600  # 24 hours cache for .srs rule-set files

GEO_RULESETS: tuple[tuple[str, str], ...] = (
    ("geoblock", ITDOG_GEOBLOCK_SRS_URL),
    ("google_ai", ITDOG_GOOGLE_AI_SRS_URL),
)

RU_RULESETS: tuple[tuple[str, str], ...] = (
    ("geosite_ru", RU_GEOSITE_SRS_URL),
    ("geoip_ru", RU_GEOIP_SRS_URL),
)

_ZAPRET2_BIN_SUBDIR_MAP = {
    "amd64": "linux-x86_64",
    "386": "linux-x86",
    "arm64": "linux-arm64",
    "armv7": "linux-arm",
    "mipsel": "linux-mipsel",
    "mips": "linux-mips",
}


@dataclass
class BundlePaths:
    root_dir: Path
    winws2_exe: Path  # winws2.exe on Windows, nfqws2 on Linux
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


def _make_executable(path: Path) -> None:
    if IS_LINUX and path.exists():
        try:
            mode = path.stat().st_mode
            os.chmod(path, mode | 0o755)
        except OSError as exc:
            logger.debug("chmod failed for %s: %s", path, exc)


def _extract_archive(archive_path: Path, extract_dir: Path) -> None:
    extract_dir.mkdir(parents=True, exist_ok=True)
    low = archive_path.name.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(extract_dir)
        return

    if low.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            try:
                tf.extractall(extract_dir, filter="data")
            except TypeError:
                tf.extractall(extract_dir)
        return

    raise RuntimeError(f"Неподдерживаемый формат архива: {archive_path.name}")


def _load_update_cache() -> dict[str, Any]:
    if not UPDATE_CACHE_FILE.exists():
        return {}
    try:
        data = json.loads(UPDATE_CACHE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.debug("Failed to read update_cache.json: %s", exc)
        return {}


def _save_update_cache(cache: dict[str, Any]) -> None:
    ensure_app_dirs()
    payload = json.dumps(cache, ensure_ascii=False, indent=2)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(APP_DIR),
                prefix="update_cache_",
                suffix=".tmp",
                delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, UPDATE_CACHE_FILE)
    except Exception as exc:
        logger.debug("Failed to save update_cache.json: %s", exc)
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _get_fresh_cache_entry(cache_key: str, ttl_sec: int = UPDATE_CHECK_TTL_SEC) -> dict[str, Any] | None:
    entry = _load_update_cache().get(cache_key)
    if not isinstance(entry, dict):
        return None
    try:
        checked_at = float(entry.get("checked_at", 0.0))
    except (TypeError, ValueError):
        return None
    if (time.time() - checked_at) < ttl_sec:
        return entry
    return None


def _set_cache_entry(cache_key: str, entry: dict[str, Any]) -> None:
    cache = _load_update_cache()
    payload = dict(entry)
    payload["checked_at"] = time.time()
    cache[cache_key] = payload
    _save_update_cache(cache)


def _extract_sha256_digest(asset: dict[str, Any]) -> str:
    digest = str(asset.get("digest") or "").strip().lower()
    if digest.startswith("sha256:"):
        hex_part = digest.split(":", 1)[1].strip()
        if re.fullmatch(r"[0-9a-f]{64}", hex_part):
            return hex_part
    return ""


def _verify_sha256(file_path: Path, expected_hex: str) -> None:
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    actual = hasher.hexdigest().lower()
    if actual != expected_hex.lower():
        try:
            file_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise RuntimeError(
            f"Контрольная сумма SHA-256 не совпала (ожидалось {expected_hex[:12]}..., получено {actual[:12]}...)"
        )
    logger.info("SHA-256 verified for %s (%s...)", file_path.name, actual[:12])


def _stop_own_binary(exe_name: str) -> None:
    """Stop our own running instance of exe_name (lazy import to avoid circular import)."""
    try:
        from core.orchestrator import stop_app_processes

        stopped = stop_app_processes((exe_name,), retries=1)
        if stopped:
            logger.info("Stopped before update: %s", stopped)
            time.sleep(0.3)
    except Exception as exc:
        logger.debug("Could not stop %s before update: %s", exe_name, exc)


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

            if console is None:
                with dest_path.open("wb") as f:
                    for chunk in stream.iter_bytes(chunk_size=65536):
                        f.write(chunk)
                return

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


def _sync_single_file(src: Path, dst: Path, copy_if_missing: bool = False) -> None:
    if not src.exists():
        return
    if copy_if_missing:
        if not dst.exists():
            shutil.copy2(src, dst)
            logger.info("Initialized user file %s -> %s", src.name, dst)
        return
    if not dst.exists() or src.stat().st_mtime > dst.stat().st_mtime:
        shutil.copy2(src, dst)
        logger.info("Synced %s -> %s", src.name, dst)


def _merge_missing_domain_text(src_text: str, dst: Path) -> None:
    """Append newly added default domains into an existing user list without deleting user lines."""
    if not dst.exists():
        dst.write_text(src_text, encoding="utf-8")
        logger.info("Initialized user domain list %s", dst)
        return

    existing_raw = dst.read_text(encoding="utf-8", errors="replace")
    existing_set: set[str] = set()
    for raw in existing_raw.splitlines():
        ln = raw.strip().lower()
        if ln and not ln.startswith("#"):
            existing_set.add(ln)

    missing: list[str] = []
    seen_missing: set[str] = set()
    for raw in src_text.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        low = ln.lower()
        if low not in existing_set and low not in seen_missing:
            seen_missing.add(low)
            missing.append(ln)

    if not missing:
        return

    prefix = "" if (not existing_raw or existing_raw.endswith("\n")) else "\n"
    addition = prefix + "\n# Автодобавлено при обновлении Kalitka\n" + "\n".join(missing) + "\n"
    dst.write_text(existing_raw + addition, encoding="utf-8")
    logger.info("Merged %d new default domain(s) into %s: %s", len(missing), dst.name, ", ".join(missing))


def _merge_missing_domains(src: Path, dst: Path) -> None:
    if not src.exists():
        return
    _merge_missing_domain_text(src.read_text(encoding="utf-8", errors="replace"), dst)


def _find_linux_nfqws2_in_tree(root_dir: Path) -> Path | None:
    arch = get_normalized_arch()
    subdir = _ZAPRET2_BIN_SUBDIR_MAP.get(arch, "linux-x86_64")
    for cand in (
            root_dir / "binaries" / subdir / "nfqws2",
            root_dir / "binaries" / "my" / "nfqws2",
    ):
        if cand.is_file():
            return cand
    matches = [p for p in root_dir.rglob("nfqws2") if p.is_file() and subdir in str(p)]
    if matches:
        return matches[0]
    return None


def discover_bundle_paths(root_dir: Path = BUNDLE_DIR) -> BundlePaths | None:
    if not root_dir.exists():
        return None

    def _find_lua(filename: str) -> Path | None:
        matches = list(root_dir.rglob(filename))
        if not matches:
            return None
        matches.sort(key=lambda p: (0 if ("zapret2" in str(p).lower() or "nfq2" in str(p).lower()) else 1,
                                    len(str(p))))
        return matches[0]

    lua_lib = _find_lua("zapret-lib.lua")
    lua_antidpi = _find_lua("zapret-antidpi.lua")
    lua_auto = _find_lua("zapret-auto.lua")
    if not (lua_lib and lua_antidpi and lua_auto):
        return None

    bc2_matches = list(root_dir.rglob("blockcheck2.sh"))
    bc2_path = bc2_matches[0] if bc2_matches else None

    if IS_LINUX:
        nfqws2_in_tree = _find_linux_nfqws2_in_tree(root_dir)
        dpi_exe = NFQWS2_EXE if NFQWS2_EXE.is_file() else nfqws2_in_tree
        if dpi_exe is None:
            logger.error("nfqws2 not found inside %s for arch=%s", root_dir, get_normalized_arch())
            return None
        _make_executable(dpi_exe)
        if bc2_path is not None:
            _make_executable(bc2_path)
        return BundlePaths(
            root_dir=root_dir,
            winws2_exe=dpi_exe,
            lua_lib=lua_lib,
            lua_antidpi=lua_antidpi,
            lua_auto=lua_auto,
            cygwin_bash=None,
            blockcheck2_sh=bc2_path,
        )

    winws2_candidates = list(root_dir.rglob("winws2.exe"))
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
        logger.error("winws2.exe not found inside %s", root_dir)
        return None

    bash_matches = [p for p in root_dir.rglob("bash.exe") if "cygwin" in str(p).lower()]
    return BundlePaths(
        root_dir=root_dir,
        winws2_exe=standalone_exe,
        lua_lib=lua_lib,
        lua_antidpi=lua_antidpi,
        lua_auto=lua_auto,
        cygwin_bash=bash_matches[0] if bash_matches else None,
        blockcheck2_sh=bc2_path,
    )


def sync_runtime_configs() -> tuple[bool, str]:
    ensure_app_dirs()
    state = load_state()

    # Preserve user edits across updates in all domain lists (non-destructive merge for defaults)
    _merge_missing_domains(LOCAL_DOMAINS_YOUTUBE, RUNTIME_DOMAINS_YOUTUBE)
    _merge_missing_domains(LOCAL_DOMAINS_DISCORD, RUNTIME_DOMAINS_DISCORD)
    _sync_single_file(LOCAL_DOMAINS_WARP, RUNTIME_DOMAINS_WARP, copy_if_missing=True)
    _merge_missing_domains(LOCAL_DOMAINS_GEO, RUNTIME_DOMAINS_GEO)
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
                    ("domains_geo.txt", RUNTIME_DOMAINS_GEO),
                    ("geosite_warp.json", RUNTIME_GEOSITE_WARP),
            ):
                if target == RUNTIME_DOMAINS_WARP and target.exists():
                    continue
                r = client.get(f"{remote_base}/{fname}")
                if r.status_code == 200 and r.text.strip():
                    if target in (RUNTIME_DOMAINS_YOUTUBE, RUNTIME_DOMAINS_DISCORD, RUNTIME_DOMAINS_GEO):
                        _merge_missing_domain_text(r.text, target)
                    else:
                        target.write_text(r.text, encoding="utf-8")
        save_state(state)
        return True, "Стратегии и списки доменов обновлены с удалённого источника."
    except Exception as exc:
        logger.warning("Remote config sync failed: %s", exc)
        return False, f"Удалённое обновление конфигов не удалось ({exc}); оставлены локальные."


def _check_and_update_linux_zapret2(
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, BundlePaths | None]:
    ensure_app_dirs()
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    current_ver = state.get("bundle_commit", "")
    existing_paths = discover_bundle_paths()

    latest_ver = ""
    download_url = ""
    expected_sha256 = ""
    cache_key = "zapret2_linux_release"

    cached = None if (force or existing_paths is None) else _get_fresh_cache_entry(cache_key)
    if cached is not None and (existing_paths is not None or bool(cached.get("download_url"))):
        latest_ver = str(cached.get("latest", ""))
        download_url = str(cached.get("download_url") or "")
        expected_sha256 = str(cached.get("sha256") or "")
    else:
        try:
            with httpx.Client(
                    timeout=10.0,
                    trust_env=False,
                    headers={"User-Agent": "kalitka-updater"},
                    follow_redirects=True,
            ) as client:
                resp = client.get(ZAPRET2_API_URL)
                if resp.status_code == 200:
                    data = resp.json()
                    latest_ver = str(data.get("tag_name", ""))
                    for asset in data.get("assets", []):
                        aname = str(asset.get("name", ""))
                        if re.fullmatch(r"zapret2-v?[\d.]+\.tar\.gz", aname, re.IGNORECASE):
                            download_url = str(asset.get("browser_download_url") or "")
                            expected_sha256 = _extract_sha256_digest(asset)
                            break
                    if not download_url:
                        for asset in data.get("assets", []):
                            aname = str(asset.get("name", ""))
                            if aname.lower().endswith(".tar.gz") and "openwrt" not in aname.lower():
                                download_url = str(asset.get("browser_download_url") or "")
                                expected_sha256 = _extract_sha256_digest(asset)
                                break
                    if latest_ver and download_url:
                        _set_cache_entry(
                            cache_key,
                            {"latest": latest_ver, "download_url": download_url, "sha256": expected_sha256},
                        )
        except Exception as exc:
            logger.warning("Failed to check bol-van/zapret2 release: %s", exc)

    need_download = force or (existing_paths is None) or (bool(latest_ver) and latest_ver != current_ver)
    if not need_download:
        return True, f"Движок zapret2 (nfqws2) актуален ({current_ver or 'local'}).", existing_paths

    if not download_url:
        if existing_paths is not None:
            return False, "Не удалось получить ссылку на релиз zapret2; используется локальная версия.", existing_paths
        return False, "Не удалось получить ссылку на релиз bol-van/zapret2.", None

    tmp_dir = _get_app_tmp_dir("zapret2_")
    tar_path = tmp_dir / "zapret2.tar.gz"
    extract_dir = tmp_dir / "extracted"
    backup_dir = APP_DIR / "zapret2.bak"

    try:
        _stream_download_with_progress(download_url, tar_path, f"Скачиваю zapret2 ({latest_ver or 'latest'})", console)
        if expected_sha256:
            _verify_sha256(tar_path, expected_sha256)

        _extract_archive(tar_path, extract_dir)
        subfolders = [p for p in extract_dir.iterdir() if p.is_dir()]
        source_root = subfolders[0] if len(subfolders) == 1 else extract_dir

        nfqws2_src = _find_linux_nfqws2_in_tree(source_root)
        if nfqws2_src is None:
            raise RuntimeError(
                f"В архиве zapret2 не найден бинарник nfqws2 для архитектуры {get_normalized_arch()}."
            )

        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)

        moved_old = False
        if BUNDLE_DIR.exists():
            _stop_own_binary("nfqws2")
            BUNDLE_DIR.rename(backup_dir)
            moved_old = True

        try:
            shutil.move(str(source_root), str(BUNDLE_DIR))
        except Exception:
            if moved_old and backup_dir.exists() and not BUNDLE_DIR.exists():
                try:
                    backup_dir.rename(BUNDLE_DIR)
                except OSError as restore_exc:
                    logger.error("Failed to rollback zapret2.bak: %s", restore_exc)
            raise
        else:
            if moved_old and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)

        nfqws2_installed = _find_linux_nfqws2_in_tree(BUNDLE_DIR)
        if nfqws2_installed is not None:
            tmp_bin = NFQWS2_EXE.with_suffix(".tmp")
            shutil.copy2(nfqws2_installed, tmp_bin)
            _make_executable(tmp_bin)
            os.replace(tmp_bin, NFQWS2_EXE)

        paths = discover_bundle_paths()
        if paths is None:
            raise RuntimeError("Не удалось инициализировать обновлённый zapret2 (nfqws2 + Lua-модули).")

        if latest_ver:
            state["bundle_commit"] = latest_ver
            save_state(state)

        return True, f"Движок zapret2 (nfqws2) обновлён ({latest_ver or 'latest'}).", paths
    except Exception as exc:
        logger.exception("zapret2 Linux download/install failed: %s", exc)
        if existing_paths is not None:
            return False, f"Ошибка обновления zapret2 ({exc}), используется локальная версия.", existing_paths
        return False, f"Критическая ошибка загрузки zapret2: {exc}", None
    finally:
        _cleanup_app_tmp(tmp_dir)


def check_and_update_bundle(
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, BundlePaths | None]:
    if IS_LINUX:
        return _check_and_update_linux_zapret2(force=force, console=console)

    ensure_app_dirs()
    state = load_state()
    current_sha = state.get("bundle_commit", "")
    existing_paths = discover_bundle_paths()

    latest_sha = ""
    cache_key = "bundle_commit"
    cached = None if (force or existing_paths is None) else _get_fresh_cache_entry(cache_key)
    if cached is not None:
        latest_sha = str(cached.get("latest", ""))
        logger.debug("Using cached bundle commit check: %s", latest_sha[:7] or "<empty>")
    else:
        try:
            with httpx.Client(
                    timeout=10.0,
                    trust_env=False,
                    headers={"User-Agent": "kalitka-updater"},
                    follow_redirects=True,
            ) as client:
                resp = client.get(BUNDLE_COMMIT_API)
                if resp.status_code == 200:
                    latest_sha = str(resp.json().get("sha", ""))
                    if latest_sha:
                        _set_cache_entry(cache_key, {"latest": latest_sha})
        except Exception as exc:
            logger.warning("Failed to check bol-van/zapret-win-bundle commit: %s", exc)

    need_download = force or (existing_paths is None) or (bool(latest_sha) and latest_sha != current_sha)
    if not need_download:
        return True, f"Движок zapret2 актуален ({current_sha[:7] or 'local'}).", existing_paths

    tmp_dir = _get_app_tmp_dir("bundle_")
    zip_path = tmp_dir / "bundle.zip"
    extract_dir = tmp_dir / "extracted"
    backup_dir = APP_DIR / "bundle.bak"

    try:
        logger.debug(
            "zapret-win-bundle master.zip does not expose a release SHA-256 digest; skipping checksum verification.")
        _stream_download_with_progress(BUNDLE_ZIP_URL, zip_path, "Скачиваю zapret-win-bundle", console)
        _extract_archive(zip_path, extract_dir)

        subfolders = [p for p in extract_dir.iterdir() if p.is_dir()]
        source_root = subfolders[0] if len(subfolders) == 1 else extract_dir

        if discover_bundle_paths(source_root) is None:
            raise RuntimeError("Скачанный архив не содержит winws2.exe и обязательных Lua-модулей.")

        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)

        moved_old = False
        if BUNDLE_DIR.exists():
            _stop_own_binary("winws2.exe")
            BUNDLE_DIR.rename(backup_dir)
            moved_old = True

        try:
            shutil.move(str(source_root), str(BUNDLE_DIR))
        except Exception:
            if moved_old and backup_dir.exists() and not BUNDLE_DIR.exists():
                try:
                    backup_dir.rename(BUNDLE_DIR)
                except OSError as restore_exc:
                    logger.error("Failed to rollback bundle.bak: %s", restore_exc)
            raise
        else:
            if moved_old and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)

        paths = discover_bundle_paths()
        if paths is None:
            raise RuntimeError("Не удалось инициализировать обновлённый zapret-win-bundle.")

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


def _match_release_asset(assets: list[dict], patterns: tuple[str, ...]) -> dict[str, Any] | None:
    """Try asset regex patterns in priority order (lets non-UPX / exact matches win over fallbacks)."""
    for pattern in patterns:
        for asset in assets:
            aname = str(asset.get("name", ""))
            if re.search(pattern, aname, re.IGNORECASE):
                return asset
    return None


def _update_github_release_exe(
        label: str,
        api_url: str,
        asset_patterns: tuple[str, ...],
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
    expected_sha256 = ""

    arch = get_normalized_arch()
    cache_key = f"{state_key}_{'linux' if IS_LINUX else 'win'}_{arch}"
    cached = None if force else _get_fresh_cache_entry(cache_key)
    use_cache = cached is not None and (dest_exe.exists() or bool(cached.get("download_url")))
    if use_cache and cached is not None:
        latest_ver = str(cached.get("latest", ""))
        download_url = str(cached.get("download_url") or fallback_url)
        expected_sha256 = str(cached.get("sha256") or "")
        logger.debug("Using cached release check for %s: %s", label, latest_ver or "<empty>")
    else:
        try:
            with httpx.Client(
                    timeout=10.0,
                    trust_env=False,
                    headers={"User-Agent": "kalitka-updater"},
                    follow_redirects=True,
            ) as client:
                resp = client.get(api_url)
                if resp.status_code == 200:
                    data = resp.json()
                    latest_ver = str(data.get("tag_name", ""))
                    matched = _match_release_asset(list(data.get("assets") or []), asset_patterns)
                    if matched is not None:
                        download_url = str(matched.get("browser_download_url") or download_url)
                        expected_sha256 = _extract_sha256_digest(matched)
                    if latest_ver:
                        _set_cache_entry(
                            cache_key,
                            {
                                "latest": latest_ver,
                                "download_url": download_url,
                                "sha256": expected_sha256,
                            },
                        )
        except Exception as exc:
            logger.warning("Failed to check %s version: %s", label, exc)

    need_download = force or (not dest_exe.exists()) or (bool(latest_ver) and latest_ver != current_ver)
    if not need_download:
        _make_executable(dest_exe)
        return True, f"{label} актуален ({current_ver or 'local'}).", dest_exe

    if not download_url:
        if dest_exe.exists():
            _make_executable(dest_exe)
            return False, f"Не найден релиз {label}; используется локальная версия.", dest_exe
        return False, f"Не удалось получить ссылку на {label} (архитектура: {arch}).", None

    tmp_dir = _get_app_tmp_dir(f"{exe_name.replace('.exe', '')}_")
    url_filename = download_url.split("?", 1)[0].rsplit("/", 1)[-1]
    archive_ext = ".tar.gz" if url_filename.lower().endswith(".tar.gz") else (
        ".tgz" if url_filename.lower().endswith(".tgz") else ".zip"
    )
    archive_path = tmp_dir / f"pkg{archive_ext}"
    extract_dir = tmp_dir / "extracted"
    tmp_exe: Path | None = None

    try:
        _stream_download_with_progress(download_url, archive_path, f"Скачиваю {label} ({latest_ver or 'latest'})",
                                       console)
        if expected_sha256:
            _verify_sha256(archive_path, expected_sha256)
        else:
            logger.debug("No SHA-256 digest provided by GitHub API for %s; skipping checksum verification.", label)

        _extract_archive(archive_path, extract_dir)

        found = next((p for p in extract_dir.rglob(exe_name) if p.is_file()), None)
        if not found:
            raise RuntimeError(f"В архиве не найден {exe_name}")

        tmp_exe = dest_exe.with_name(dest_exe.name + ".tmp")
        shutil.copy2(found, tmp_exe)
        _make_executable(tmp_exe)
        if dest_exe.exists():
            _stop_own_binary(exe_name)
        os.replace(tmp_exe, dest_exe)
        _make_executable(dest_exe)
        tmp_exe = None

        if latest_ver:
            state[state_key] = latest_ver
            save_state(state)

        return True, f"{label} обновлён ({latest_ver or 'latest'}).", dest_exe
    except Exception as exc:
        logger.exception("%s download failed: %s", label, exc)
        if tmp_exe is not None:
            try:
                tmp_exe.unlink(missing_ok=True)
            except OSError:
                pass
        if dest_exe.exists():
            _make_executable(dest_exe)
            return False, f"Ошибка обновления {label} ({exc}), используется локальная версия.", dest_exe
        return False, f"Не удалось скачать {label} ({exc}).", None
    finally:
        _cleanup_app_tmp(tmp_dir)


def check_and_update_deno(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    if IS_WINDOWS:
        return _update_github_release_exe(
            label="JS-рантайм Deno",
            api_url=DENO_API_URL,
            asset_patterns=(r"^deno-x86_64-pc-windows-msvc\.zip$",),
            exe_name="deno.exe",
            dest_exe=DENO_EXE,
            state_key="deno_version",
            fallback_url=DENO_ZIP_URL,
            force=force,
            console=console,
        )

    arch = get_normalized_arch()
    deno_linux_map = {
        "amd64": (r"^deno-x86_64-unknown-linux-gnu\.zip$",),
        "arm64": (r"^deno-aarch64-unknown-linux-gnu\.zip$",),
    }
    patterns = deno_linux_map.get(arch)
    if not patterns:
        return False, f"JS-рантайм Deno не выпускается для архитектуры {arch} (пропущен).", None

    return _update_github_release_exe(
        label="JS-рантайм Deno",
        api_url=DENO_API_URL,
        asset_patterns=patterns,
        exe_name="deno",
        dest_exe=DENO_EXE,
        state_key="deno_version",
        force=force,
        console=console,
    )


def check_and_update_tg_proxy(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    if IS_WINDOWS:
        return _update_github_release_exe(
            label="tg-ws-proxy-rs",
            api_url=TG_PROXY_API_URL,
            asset_patterns=(r"x86_64-pc-windows-gnu\.zip$",),
            exe_name="tg-ws-proxy.exe",
            dest_exe=TG_PROXY_EXE,
            state_key="tg_proxy_version",
            fallback_url=TG_PROXY_ZIP_URL,
            force=force,
            console=console,
        )

    arch = get_normalized_arch()
    tg_linux_map = {
        "amd64": (
            r"^tg-ws-proxy-x86_64-unknown-linux-musl\.tar\.gz$",
            r"^tg-ws-proxy-x86_64-unknown-linux-musl-upx\.tar\.gz$",
        ),
        "arm64": (
            r"^tg-ws-proxy-aarch64-unknown-linux-musl\.tar\.gz$",
            r"^tg-ws-proxy-aarch64-unknown-linux-musl-upx\.tar\.gz$",
        ),
        "armv7": (
            r"^tg-ws-proxy-armv7-unknown-linux-musleabihf\.tar\.gz$",
            r"^tg-ws-proxy-armv7-unknown-linux-musleabi\.tar\.gz$",
            r"^tg-ws-proxy-armv7-unknown-linux-musleabihf-upx\.tar\.gz$",
        ),
        "mipsel": (
            r"^tg-ws-proxy-mipsel-unknown-linux-musl\.tar\.gz$",
            r"^tg-ws-proxy-mipsel-unknown-linux-musl-upx\.tar\.gz$",
        ),
        "mips": (
            r"^tg-ws-proxy-mips-unknown-linux-musl\.tar\.gz$",
            r"^tg-ws-proxy-mips-unknown-linux-musl-upx\.tar\.gz$",
        ),
    }
    patterns = tg_linux_map.get(arch, (rf"{re.escape(arch)}.*unknown-linux-musl.*\.tar\.gz$",))
    return _update_github_release_exe(
        label="tg-ws-proxy-rs",
        api_url=TG_PROXY_API_URL,
        asset_patterns=patterns,
        exe_name="tg-ws-proxy",
        dest_exe=TG_PROXY_EXE,
        state_key="tg_proxy_version",
        force=force,
        console=console,
    )


def check_and_update_usque(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    if IS_WINDOWS:
        return _update_github_release_exe(
            label="usque (WARP MASQUE)",
            api_url=USQUE_API_URL,
            asset_patterns=(r"windows.*amd64.*\.zip$",),
            exe_name="usque.exe",
            dest_exe=USQUE_EXE,
            state_key="usque_version",
            force=force,
            console=console,
        )

    arch = get_normalized_arch()
    usque_linux_map = {
        "amd64": (r"linux[_-]amd64.*\.zip$", r"linux[_-]x86_64.*\.zip$"),
        "arm64": (r"linux[_-]arm64.*\.zip$", r"linux[_-]aarch64.*\.zip$"),
        "armv7": (r"linux[_-]armv7.*\.zip$", r"linux[_-]armhf.*\.zip$", r"linux[_-]arm\b.*\.zip$"),
        "386": (r"linux[_-]386.*\.zip$", r"linux[_-]i386.*\.zip$"),
        "mips": (r"linux[_-]mips\b.*\.zip$",),
        "mipsel": (r"linux[_-]mipsel.*\.zip$", r"linux[_-]mipsle.*\.zip$"),
    }
    patterns = usque_linux_map.get(arch, (rf"linux.*{re.escape(arch)}.*\.zip$",))
    return _update_github_release_exe(
        label="usque (WARP MASQUE)",
        api_url=USQUE_API_URL,
        asset_patterns=patterns,
        exe_name="usque",
        dest_exe=USQUE_EXE,
        state_key="usque_version",
        force=force,
        console=console,
    )


def check_and_update_singbox(force: bool = False, console: Console | None = None) -> tuple[bool, str, Path | None]:
    if IS_WINDOWS:
        return _update_github_release_exe(
            label="sing-box",
            api_url=SINGBOX_API_URL,
            asset_patterns=(r"windows-amd64\.zip$",),
            exe_name="sing-box.exe",
            dest_exe=SINGBOX_EXE,
            state_key="singbox_version",
            force=force,
            console=console,
        )

    arch = get_normalized_arch()
    sb_linux_map = {
        "amd64": (r"linux-amd64\.tar\.gz$",),
        "arm64": (r"linux-arm64\.tar\.gz$",),
        "armv7": (r"linux-armv7\.tar\.gz$",),
        "386": (r"linux-386\.tar\.gz$",),
        "mips": (r"linux-mips\.tar\.gz$", r"linux-mips-softfloat\.tar\.gz$"),
        "mipsel": (r"linux-mipsel\.tar\.gz$", r"linux-mipsle\.tar\.gz$", r"linux-mipsle-softfloat\.tar\.gz$"),
    }
    patterns = sb_linux_map.get(arch, (rf"linux-{re.escape(arch)}\.tar\.gz$",))
    return _update_github_release_exe(
        label="sing-box",
        api_url=SINGBOX_API_URL,
        asset_patterns=patterns,
        exe_name="sing-box",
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
        tmp_dest = dest.with_suffix(".srs.tmp")
        try:
            _stream_download_with_progress(url, tmp_dest, f"Загрузка rule-set: {cid}.srs", console)
            if tmp_dest.stat().st_size <= 32:
                raise RuntimeError("скачанный .srs файл слишком мал")
            os.replace(tmp_dest, dest)
            local_map[cid] = dest
            logger.info("Downloaded rule-set %s -> %s", cid, dest)
        except Exception as exc:
            try:
                tmp_dest.unlink(missing_ok=True)
            except OSError:
                pass
            logger.warning("Failed to download rule-set %s: %s", cid, exc)
            if dest.exists() and dest.stat().st_size > 32:
                local_map[cid] = dest
                warnings.append(f"{cid}.srs: ошибка обновления, используется локальная копия.")
            else:
                warnings.append(f"{cid}.srs: не удалось скачать ({exc}).")

    return local_map, warnings


def _download_cached_ruleset_group(
        items: tuple[tuple[str, str], ...],
        label_prefix: str,
        force: bool = False,
        console: Console | None = None,
) -> tuple[dict[str, Path], list[str]]:
    ensure_app_dirs()
    local_map: dict[str, Path] = {}
    warnings: list[str] = []

    for cid, url in items:
        dest = RULESETS_DIR / f"{cid}.srs"
        is_fresh = False
        if dest.exists() and dest.stat().st_size > 32 and not force:
            try:
                is_fresh = (time.time() - dest.stat().st_mtime) < GEO_RULESET_TTL_SEC
            except OSError:
                is_fresh = False
        if is_fresh:
            local_map[cid] = dest
            continue

        tmp_dest = dest.with_suffix(".srs.tmp")
        try:
            _stream_download_with_progress(url, tmp_dest, f"{label_prefix}: {cid}.srs", console)
            if tmp_dest.stat().st_size <= 32:
                raise RuntimeError("скачанный .srs файл слишком мал")
            os.replace(tmp_dest, dest)
            local_map[cid] = dest
            logger.info("Downloaded rule-set %s -> %s", cid, dest)
        except Exception as exc:
            try:
                tmp_dest.unlink(missing_ok=True)
            except OSError:
                pass
            logger.warning("Failed to download rule-set %s: %s", cid, exc)
            if dest.exists() and dest.stat().st_size > 32:
                local_map[cid] = dest
                warnings.append(f"{cid}.srs: ошибка обновления, используется локальная копия.")
            else:
                warnings.append(f"{cid}.srs: не удалось скачать ({exc}).")

    return local_map, warnings


def download_geo_rulesets(
        force: bool = False,
        console: Console | None = None,
) -> tuple[dict[str, Path], list[str]]:
    """Automatically download itdoginfo geoblock.srs and google_ai.srs locally (24h TTL, offline-safe)."""
    return _download_cached_ruleset_group(GEO_RULESETS, "Загрузка списка itdoginfo", force=force, console=console)


def download_ru_rulesets(
        force: bool = False,
        console: Console | None = None,
) -> tuple[dict[str, Path], list[str]]:
    """Automatically download Russian direct rule-sets for Smart subscription mode (24h TTL, offline-safe)."""
    return _download_cached_ruleset_group(RU_RULESETS, "Загрузка списка РФ", force=force, console=console)
