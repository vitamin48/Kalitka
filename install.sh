#!/usr/bin/env bash
set -euo pipefail

# === НАСТРОЙКИ РЕПОЗИТОРИЯ ===
REPO_OWNER="vitamin48"
REPO_NAME="Kalitka"
BRANCH="main"
# =============================

SCRIPT_RAW_URL="https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/${BRANCH}/install.sh"
REPO_COMMIT_API="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/commits/${BRANCH}"
REPO_TAR_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/archive/refs/heads/${BRANCH}.tar.gz"

APP_DIR="${KALITKA_APP_DIR:-/opt/kalitka}"
TMP_BASE="${APP_DIR}/_tmp"
VENV_DIR="${APP_DIR}/venv"
PY_EXE="${VENV_DIR}/bin/python"
CODE_DIR="${APP_DIR}/app"
BACKUP_DIR="${APP_DIR}/app_old"
LAUNCHER_COPY="${APP_DIR}/launcher.sh"
APP_COMMIT_FILE="${APP_DIR}/.app_commit"
REQ_HASH_FILE="${APP_DIR}/.req_hash"
BIN_WRAPPER="/usr/local/bin/kalitka"

on_error() {
    echo ""
    echo "[X] Ошибка установки/запуска (строка $1)." >&2
    if [[ -e /dev/tty ]]; then
        read -r -p "Нажмите Enter для закрытия..." _ </dev/tty || true
    fi
}
trap 'on_error $LINENO' ERR

# 1. Проверка прав root (при необходимости перезапускаем через sudo)
if [[ "$(id -u)" -ne 0 ]]; then
    echo "[*] Запрашиваю права суперпользователя (sudo)..."
    SCRIPT_SELF="${BASH_SOURCE[0]:-}"
    if [[ -n "$SCRIPT_SELF" && -f "$SCRIPT_SELF" ]]; then
        exec sudo bash "$SCRIPT_SELF" "$@"
    else
        exec sudo bash -c "curl -fsSL '$SCRIPT_RAW_URL' -o /tmp/kalitka-install.sh && bash /tmp/kalitka-install.sh && rm -f /tmp/kalitka-install.sh"
    fi
fi

# 2. Базовые пакеты Ubuntu / Debian
ensure_apt_packages() {
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "[!] apt-get не найден — убедитесь, что установлены python3, python3-venv, curl, tar, unzip, nftables, iproute2."
        return 0
    fi

    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=(python3)
    python3 -c "import venv, ensurepip" >/dev/null 2>&1 || missing+=(python3-venv)
    command -v curl >/dev/null 2>&1 || missing+=(curl)
    command -v tar >/dev/null 2>&1 || missing+=(tar)
    command -v unzip >/dev/null 2>&1 || missing+=(unzip)
    command -v nft >/dev/null 2>&1 || missing+=(nftables)
    command -v ip >/dev/null 2>&1 || missing+=(iproute2)

    if (( ${#missing[@]} > 0 )); then
        echo "[*] Устанавливаю системные зависимости: ${missing[*]} ..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq "${missing[@]}"
        echo "[OK] Системные зависимости установлены."
    fi
}

ensure_apt_packages

mkdir -p "$APP_DIR"
cd "$APP_DIR"

# 3. Создание изолированного Python venv (пересоздаёт битый venv, если в нём нет pip)
if [[ ! -x "$PY_EXE" ]] || ! "$PY_EXE" -m pip --version >/dev/null 2>&1; then
    echo "[*] Создаю виртуальное окружение Python (${VENV_DIR})..."
    rm -rf "$VENV_DIR"
    python3 -m venv "$VENV_DIR"
    "$PY_EXE" -m pip install --upgrade --quiet pip
    rm -f "$REQ_HASH_FILE"
    echo "[OK] Python venv готов."
fi

# 4. Скачивание или безопасное атомарное обновление кода проекта с GitHub (с оффлайн-фолбэком)
CURRENT_COMMIT=""
if [[ -f "$APP_COMMIT_FILE" ]]; then
    CURRENT_COMMIT="$(tr -d '[:space:]' < "$APP_COMMIT_FILE" || true)"
fi

LATEST_COMMIT=""
GITHUB_REACHABLE=1
if COMMIT_JSON="$(curl -fsSL --max-time 4 -A "Kalitka-Bootstrap" "$REPO_COMMIT_API" 2>/dev/null)"; then
    LATEST_COMMIT="$(
        printf '%s' "$COMMIT_JSON" | "$PY_EXE" -c '
import json, sys
try:
    print(json.load(sys.stdin).get("sha", ""))
except Exception:
    pass
'
    )"
else
    GITHUB_REACHABLE=0
    if [[ -f "${CODE_DIR}/main.py" && -f "${CODE_DIR}/requirements.txt" ]]; then
        echo "[!] GitHub недоступен — запускаю локальную версию."
    else
        echo "[!] Не удалось проверить версию через API, пробую скачать архив..."
    fi
fi

HAS_COMPLETE_LOCAL=0
if [[ -f "${CODE_DIR}/main.py" && -f "${CODE_DIR}/requirements.txt" ]]; then
    HAS_COMPLETE_LOCAL=1
fi

NEED_APP_UPDATE=0
if [[ "$HAS_COMPLETE_LOCAL" -eq 0 ]]; then
    NEED_APP_UPDATE=1
elif [[ "$GITHUB_REACHABLE" -eq 1 && -n "$LATEST_COMMIT" && "$LATEST_COMMIT" != "$CURRENT_COMMIT" ]]; then
    NEED_APP_UPDATE=1
fi

if [[ "$NEED_APP_UPDATE" -eq 1 ]]; then
    mkdir -p "$TMP_BASE"
    REPO_TAR="${TMP_BASE}/kalitka-repo.tar.gz"
    REPO_EXTRACT="${TMP_BASE}/repo_ex"
    rm -rf "$REPO_EXTRACT" "$BACKUP_DIR" "$REPO_TAR"
    mkdir -p "$REPO_EXTRACT"

    update_ok=1
    if ! curl -fL --progress-bar -A "Kalitka-Bootstrap" "$REPO_TAR_URL" -o "$REPO_TAR"; then
        update_ok=0
    fi

    if [[ "$update_ok" -eq 1 ]]; then
        echo "[*] Распаковываю файлы проекта..."
        tar -xzf "$REPO_TAR" -C "$REPO_EXTRACT"
        ROOT_FOLDER="$(find "$REPO_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
        if [[ -z "$ROOT_FOLDER" ]]; then
            echo "[!] Пустой архив репозитория."
            update_ok=0
        else
            if [[ -d "$CODE_DIR" ]]; then
                mv "$CODE_DIR" "$BACKUP_DIR"
            fi
            if mv "$ROOT_FOLDER" "$CODE_DIR"; then
                rm -rf "$BACKUP_DIR"
            else
                if [[ ! -d "$CODE_DIR" && -d "$BACKUP_DIR" ]]; then
                    mv "$BACKUP_DIR" "$CODE_DIR" || true
                fi
                update_ok=0
            fi
        fi
    fi

    rm -rf "$REPO_TAR" "$REPO_EXTRACT"
    rmdir "$TMP_BASE" 2>/dev/null || true

    if [[ "$update_ok" -eq 1 ]]; then
        if [[ -n "$LATEST_COMMIT" ]]; then
            printf '%s' "$LATEST_COMMIT" > "$APP_COMMIT_FILE"
        fi
        echo "[OK] Код проекта обновлён."
    else
        if [[ ! -f "${CODE_DIR}/main.py" || ! -f "${CODE_DIR}/requirements.txt" ]]; then
            echo "[X] Локальная копия отсутствует или повреждена. Повторите запуск." >&2
            exit 1
        fi
        echo "[!] Ошибка обновления кода — запускаю сохранившуюся локальную копию."
    fi
fi

# Атомарное обновление launcher.sh через mv (чтобы работающий bash-процесс не сбился по смещению байтов)
if [[ -f "${CODE_DIR}/install.sh" ]]; then
    cp -f "${CODE_DIR}/install.sh" "${LAUNCHER_COPY}.tmp"
    chmod 0755 "${LAUNCHER_COPY}.tmp"
    mv -f "${LAUNCHER_COPY}.tmp" "$LAUNCHER_COPY"
fi

if [[ -f "$LAUNCHER_COPY" ]]; then
    cat > "$BIN_WRAPPER" <<EOF
#!/usr/bin/env bash
LAUNCHER="${LAUNCHER_COPY}"
if [[ "\$(id -u)" -ne 0 ]]; then
    exec sudo bash "\$LAUNCHER" "\$@"
fi
exec bash "\$LAUNCHER" "\$@"
EOF
    chmod 0755 "$BIN_WRAPPER"
fi

# 5. Установка/обновление Python-зависимостей при изменении requirements.txt
REQ_FILE="${CODE_DIR}/requirements.txt"
if [[ ! -f "$REQ_FILE" ]]; then
    echo "[X] Не найден файл ${REQ_FILE}." >&2
    exit 1
fi

REQ_HASH="$(sha256sum "$REQ_FILE" | awk '{print $1}')"
SAVED_HASH=""
if [[ -f "$REQ_HASH_FILE" ]]; then
    SAVED_HASH="$(tr -d '[:space:]' < "$REQ_HASH_FILE" || true)"
fi

if [[ "$REQ_HASH" != "$SAVED_HASH" ]]; then
    echo "[*] Устанавливаю Python-библиотеки (requirements.txt)..."
    "$PY_EXE" -m pip install --upgrade --quiet -r "$REQ_FILE"
    printf '%s' "$REQ_HASH" > "$REQ_HASH_FILE"
    echo "[OK] Зависимости установлены."
fi

# 6. Очистка экрана и запуск приложения (при запуске через пайп подключаем /dev/tty для стрелок)
clear || true
cd "$CODE_DIR"
if [[ ! -t 0 && -e /dev/tty ]]; then
    exec "$PY_EXE" "${CODE_DIR}/main.py" "$@" </dev/tty
fi
exec "$PY_EXE" "${CODE_DIR}/main.py" "$@"