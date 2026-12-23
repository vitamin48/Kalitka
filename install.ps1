[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"
$ErrorActionPreference = "Stop"

# Если локальный ярлык (-File launcher.ps1) столкнётся с неожиданной ошибкой, окно не схлопнется мгновенно
trap {
    Write-Host ""
    Write-Host "[X] Ошибка запуска: $_" -ForegroundColor Red
    if ($PSCommandPath) {
        $null = Read-Host "Нажмите Enter для закрытия окна"
    }
    break
}

# === НАСТРОЙКИ РЕПОЗИТОРИЯ ===
$RepoOwner = "vitamin48"
$RepoName  = "Kalitka"
$Branch    = "main"
# =============================

$ScriptRawUrl  = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/$Branch/install.ps1"
$RepoCommitApi = "https://api.github.com/repos/$RepoOwner/$RepoName/commits/$Branch"
$RepoZipUrl    = "https://github.com/$RepoOwner/$RepoName/archive/refs/heads/$Branch.zip"

$PythonEmbedUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
$GetPipUrl      = "https://bootstrap.pypa.io/get-pip.py"

$AppDir        = Join-Path $env:LOCALAPPDATA "Kalitka"
$TmpBase       = Join-Path $AppDir "_tmp"
$PyDir         = Join-Path $AppDir "py"
$PyExe         = Join-Path $PyDir "python.exe"
$CodeDir       = Join-Path $AppDir "app"
$BackupDir     = Join-Path $AppDir "app_old"
$LauncherCopy  = Join-Path $AppDir "launcher.ps1"
$AppCommitFile = Join-Path $AppDir ".app_commit"
$ReqHashFile   = Join-Path $AppDir ".req_hash"

function Download-FileWithProgress {
    param(
        [string]$Url,
        [string]$OutFile,
        [string]$Label
    )
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.AllowAutoRedirect = $true
    $req.UserAgent = "Kalitka-Bootstrap"
    $req.Timeout = 20000
    $req.ReadWriteTimeout = 20000

    $resp = $null
    $inStream = $null
    $outStream = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $resp = $req.GetResponse()
        $totalBytes = [long]$resp.ContentLength
        $inStream = $resp.GetResponseStream()
        $outStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)

        $buffer = New-Object byte[] 65536
        [long]$downloaded = 0
        [long]$lastTick = 0

        while ($true) {
            $read = $inStream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { break }
            $outStream.Write($buffer, 0, $read)
            $downloaded += $read

            $now = $sw.ElapsedMilliseconds
            if (($now - $lastTick) -ge 120) {
                $lastTick = $now
                $dlMb = [math]::Round($downloaded / 1MB, 2)
                if ($totalBytes -gt 0) {
                    $pct = [int][math]::Min(100, ($downloaded * 100) / $totalBytes)
                    $totMb = [math]::Round($totalBytes / 1MB, 2)
                    $filled = [int][math]::Floor($pct / 5)
                    $bar = ("#" * $filled) + ("-" * (20 - $filled))
                    Write-Host ("`r[*] {0}: [{1}] {2,3}% ({3} / {4} MB)   " -f $Label, $bar, $pct, $dlMb, $totMb) -NoNewline -ForegroundColor Cyan
                } else {
                    Write-Host ("`r[*] {0}: скачано {1} MB...   " -f $Label, $dlMb) -NoNewline -ForegroundColor Cyan
                }
            }
        }

        $finalMb = [math]::Round($downloaded / 1MB, 2)
        if ($totalBytes -gt 0) {
            $totMb = [math]::Round($totalBytes / 1MB, 2)
            Write-Host ("`r[OK] {0}: [####################] 100% ({1} / {2} MB)   " -f $Label, $finalMb, $totMb) -ForegroundColor Green
        } else {
            Write-Host ("`r[OK] {0}: скачано {1} MB.                " -f $Label, $finalMb) -ForegroundColor Green
        }
    } finally {
        $sw.Stop()
        if ($outStream) { $outStream.Dispose() }
        if ($inStream)  { $inStream.Dispose() }
        if ($resp)      { $resp.Dispose() }
    }
}

# 1. Проверка прав администратора (если нет — перезапускаем через UAC, поддерживая локальный запуск)
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[*] Запрашиваю права администратора (UAC)..." -ForegroundColor Yellow
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", "`"$PSCommandPath`""
        )
    } else {
        Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            "-NoProfile",
            "-NoExit",
            "-ExecutionPolicy", "Bypass",
            "-Command", "irm '$ScriptRawUrl' | iex"
        )
    }
    return
}

# 2. Быстрая проверка Smart App Control ДО скачивания
try {
    $sacVal = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name "VerifiedAndReputablePolicyState" -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    if ($sacVal -eq 1) {
        Write-Host ""
        Write-Host "=================================================================" -ForegroundColor Red
        Write-Host "  ВНИМАНИЕ: Включён Smart App Control!                          " -ForegroundColor Red
        Write-Host "=================================================================" -ForegroundColor Red
        Write-Host "  Он заблокирует запуск winws2.exe, deno.exe, sing-box.exe,     " -ForegroundColor Yellow
        Write-Host "  usque.exe и tg-ws-proxy.exe.                                  " -ForegroundColor Yellow
        Write-Host "  Отключите его: Безопасность Windows -> Управление приложениями" -ForegroundColor White
        Write-Host "  и браузером -> Параметры интеллектуального управления -> Выкл." -ForegroundColor White
        Write-Host "=================================================================" -ForegroundColor Red
        $ans = Read-Host "Открыть настройки сейчас? [y/n] (n - продолжить без отключения)"
        if ($ans -match '^(y|д)') {
            Start-Process "windowsdefender://appbrowser"
            return
        }
    }
} catch {}

if (-not (Test-Path $AppDir)) {
    New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
}
Set-Location $AppDir

# 3. Установка официального портативного Python Embeddable (1 раз)
if (-not (Test-Path $PyExe)) {
    New-Item -ItemType Directory -Path $TmpBase -Force | Out-Null
    $pyZip = Join-Path $TmpBase "python-embed.zip"
    try {
        Download-FileWithProgress -Url $PythonEmbedUrl -OutFile $pyZip -Label "Скачиваю портативный Python 3.12.10 (python.org)"
        Write-Host "[*] Распаковываю портативный Python..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $PyDir -Force | Out-Null
        Expand-Archive -Path $pyZip -DestinationPath $PyDir -Force

        $pthFile = Get-ChildItem -Path $PyDir -Filter "python*._pth" | Select-Object -First 1
        if ($pthFile) {
            $pthLines = Get-Content $pthFile.FullName | ForEach-Object {
                if ($_ -match '^#\s*import site') { "import site" } else { $_ }
            }
            $pthLines += "..\app"
            Set-Content -Path $pthFile.FullName -Value $pthLines -Encoding ASCII
        }
    } finally {
        Remove-Item $pyZip -Force -ErrorAction SilentlyContinue
        if ((Test-Path $TmpBase) -and -not (Get-ChildItem -Path $TmpBase -Force -ErrorAction SilentlyContinue)) {
            Remove-Item $TmpBase -Force -ErrorAction SilentlyContinue
        }
    }
}

$pipInitFile = Join-Path $PyDir "Lib\site-packages\pip\__init__.py"
if (-not (Test-Path $pipInitFile)) {
    New-Item -ItemType Directory -Path $TmpBase -Force | Out-Null
    $getPip = Join-Path $TmpBase "get-pip.py"
    try {
        Download-FileWithProgress -Url $GetPipUrl -OutFile $getPip -Label "Скачиваю get-pip.py"
        Write-Host "[*] Устанавливаю pip..." -ForegroundColor Cyan
        & $PyExe $getPip --no-warn-script-location
        if ($LASTEXITCODE -ne 0) {
            throw "get-pip.py завершился с кодом $LASTEXITCODE."
        }
    } finally {
        Remove-Item $getPip -Force -ErrorAction SilentlyContinue
        if ((Test-Path $TmpBase) -and -not (Get-ChildItem -Path $TmpBase -Force -ErrorAction SilentlyContinue)) {
            Remove-Item $TmpBase -Force -ErrorAction SilentlyContinue
        }
    }
}

# 4. Скачивание или безопасное атомарное обновление кода проекта с GitHub (с оффлайн-фолбэком)
$currentCommit = if (Test-Path $AppCommitFile) { (Get-Content $AppCommitFile -Raw).Trim() } else { "" }
$latestCommit = ""
$githubReachable = $true
try {
    $commitInfo = Invoke-RestMethod -Uri $RepoCommitApi -Headers @{ "User-Agent" = "Kalitka-Bootstrap" } -TimeoutSec 4
    $latestCommit = [string]$commitInfo.sha
} catch {
    $githubReachable = $false
    if ((Test-Path (Join-Path $CodeDir "main.py")) -and (Test-Path (Join-Path $CodeDir "requirements.txt"))) {
        Write-Host "[!] GitHub недоступен — запускаю локальную версию." -ForegroundColor Yellow
    } else {
        Write-Host "[!] Не удалось проверить версию через API, пробую скачать архив..." -ForegroundColor Yellow
    }
}

$hasCompleteLocal = (Test-Path (Join-Path $CodeDir "main.py")) -and (Test-Path (Join-Path $CodeDir "requirements.txt"))
$needAppUpdate = (-not $hasCompleteLocal) -or ($githubReachable -and $latestCommit -and $latestCommit -ne $currentCommit)

if ($needAppUpdate) {
    New-Item -ItemType Directory -Path $TmpBase -Force | Out-Null
    $repoZip = Join-Path $TmpBase "kalitka-repo.zip"
    $repoExtract = Join-Path $TmpBase "repo_ex"
    if (Test-Path $repoExtract) { Remove-Item $repoExtract -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path $BackupDir)   { Remove-Item $BackupDir -Recurse -Force -ErrorAction SilentlyContinue }

    try {
        Download-FileWithProgress -Url $RepoZipUrl -OutFile $repoZip -Label "Скачиваю код $RepoName"
        Write-Host "[*] Распаковываю файлы проекта..." -ForegroundColor Cyan
        Expand-Archive -Path $repoZip -DestinationPath $repoExtract -Force
        $rootFolder = Get-ChildItem -Path $repoExtract -Directory | Select-Object -First 1
        if (-not $rootFolder) { throw "Пустой архив репозитория." }

        $swapped = $false
        if (Test-Path $CodeDir) {
            try {
                Rename-Item -Path $CodeDir -NewName "app_old" -ErrorAction Stop
                Move-Item -Path $rootFolder.FullName -Destination $CodeDir -ErrorAction Stop
                $swapped = $true
            } catch {
                if ((-not (Test-Path $CodeDir)) -and (Test-Path $BackupDir)) {
                    Rename-Item -Path $BackupDir -NewName "app" -ErrorAction SilentlyContinue
                }
                if (-not (Test-Path $CodeDir)) {
                    New-Item -ItemType Directory -Path $CodeDir -Force | Out-Null
                }
                Copy-Item -Path "$($rootFolder.FullName)\*" -Destination $CodeDir -Recurse -Force -ErrorAction Stop
                $swapped = $true
            }
        } else {
            Move-Item -Path $rootFolder.FullName -Destination $CodeDir -ErrorAction Stop
            $swapped = $true
        }

        if ($swapped -and (Test-Path $BackupDir)) {
            Remove-Item $BackupDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        if ($latestCommit) { Set-Content -Path $AppCommitFile -Value $latestCommit -NoNewline }
        Write-Host "[OK] Код проекта обновлён." -ForegroundColor Green
    } catch {
        if ((-not (Test-Path $CodeDir)) -and (Test-Path $BackupDir)) {
            Rename-Item -Path $BackupDir -NewName "app" -ErrorAction SilentlyContinue
        }
        Write-Host "[!] Ошибка обновления кода: $_" -ForegroundColor Yellow
        if (-not ((Test-Path (Join-Path $CodeDir "main.py")) -and (Test-Path (Join-Path $CodeDir "requirements.txt")))) {
            Write-Host "[X] Локальная копия отсутствует или повреждена. Повторите запуск." -ForegroundColor Red
            if ($PSCommandPath) { $null = Read-Host "Нажмите Enter для закрытия" }
            return
        }
        Write-Host "[!] Запускаю сохранившуюся локальную копию." -ForegroundColor Yellow
    } finally {
        Remove-Item $repoZip -Force -ErrorAction SilentlyContinue
        Remove-Item $repoExtract -Recurse -Force -ErrorAction SilentlyContinue
        if ((Test-Path $TmpBase) -and -not (Get-ChildItem -Path $TmpBase -Force -ErrorAction SilentlyContinue)) {
            Remove-Item $TmpBase -Force -ErrorAction SilentlyContinue
        }
    }
}

# Сохраняем локальную копию install.ps1 как launcher.ps1 строго в UTF-8 с BOM (иначе PS 5.1 ломает кириллицу при -File)
$repoInstaller = Join-Path $CodeDir "install.ps1"
if (Test-Path $repoInstaller) {
    try {
        $rawText = [System.IO.File]::ReadAllText($repoInstaller, [System.Text.Encoding]::UTF8)
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($LauncherCopy, $rawText, $utf8Bom)
    } catch {}
}

# 5. Установка/обновление Python-зависимостей при изменении requirements.txt
$reqFile = Join-Path $CodeDir "requirements.txt"
if (-not (Test-Path $reqFile)) {
    Write-Host "[X] Не найден файл $reqFile." -ForegroundColor Red
    if ($PSCommandPath) { $null = Read-Host "Нажмите Enter для закрытия" }
    return
}
$reqHash = (Get-FileHash -Path $reqFile -Algorithm SHA256).Hash
$savedHash = if (Test-Path $ReqHashFile) { (Get-Content $ReqHashFile -Raw).Trim() } else { "" }

if ($reqHash -ne $savedHash) {
    Write-Host "[*] Устанавливаю Python-библиотеки (requirements.txt)..." -ForegroundColor Cyan
    & $PyExe -m pip install --upgrade --no-warn-script-location -r $reqFile
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[X] Не удалось установить зависимости (pip завершился с кодом $LASTEXITCODE)." -ForegroundColor Red
        if ($PSCommandPath) { $null = Read-Host "Нажмите Enter для закрытия" }
        return
    }
    Set-Content -Path $ReqHashFile -Value $reqHash -NoNewline
}

# 6. Очистка экрана и запуск приложения
Clear-Host
Set-Location $CodeDir
& $PyExe (Join-Path $CodeDir "main.py")
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "[X] Kalitka завершилась с кодом $LASTEXITCODE." -ForegroundColor Red
    if ($PSCommandPath) {
        $null = Read-Host "Нажмите Enter для закрытия окна"
    }
}