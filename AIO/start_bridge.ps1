$ErrorActionPreference = 'Stop'
$baseRaw = 'https://raw.githubusercontent.com/Alyciazsa/True-Router-T626-Pro-Superadmin-Password-Decoder/main/AIO'

# 1. If bridge is already running on 127.0.0.1:8765, report and exit cleanly
try {
    $res = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/api/health' -TimeoutSec 1
    if ($res.status -eq 'ok') {
        Write-Host "[OK] T3Unlock Bridge is already ONLINE (PID $($res.pid))" -ForegroundColor Green
        exit 0
    }
} catch {}

# 2. Locate Python even if cmd.exe PATH is broken
$pyExe = $null
$pyArgsPrefix = @()

$cmdPy = Get-Command python -ErrorAction SilentlyContinue
if ($cmdPy -and (Test-Path $cmdPy.Source)) {
    $pyExe = $cmdPy.Source
}
if (-not $pyExe) {
    $cmdLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($cmdLauncher -and (Test-Path $cmdLauncher.Source)) {
        $pyExe = $cmdLauncher.Source
        $pyArgsPrefix = @('-3')
    }
}
if (-not $pyExe) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Launcher\py.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $pyExe = $c
            if ($c -like '*\py.exe') { $pyArgsPrefix = @('-3') }
            break
        }
    }
}

if (-not $pyExe) {
    Write-Error "Python 3 was not found. Please install Python 3 from python.org."
    exit 1
}

# 3. Resolve t3unlock_bridge.py & start_bridge.ps1 (local folder first, else %LOCALAPPDATA%\T3Unlock_AIO)
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { '' }
$bridgePath = if ($scriptDir) { Join-Path $scriptDir 't3unlock_bridge.py' } else { '' }
$selfScriptPath = if ($scriptDir) { Join-Path $scriptDir 'start_bridge.ps1' } else { '' }

if (-not $bridgePath -or -not (Test-Path $bridgePath)) {
    $appDir = Join-Path $env:LOCALAPPDATA 'T3Unlock_AIO'
    if (-not (Test-Path $appDir)) { New-Item -ItemType Directory -Path $appDir -Force | Out-Null }
    $bridgePath = Join-Path $appDir 't3unlock_bridge.py'
    $selfScriptPath = Join-Path $appDir 'start_bridge.ps1'

    if (-not (Test-Path $bridgePath)) {
        Write-Host "[*] Downloading t3unlock_bridge.py to $bridgePath ..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "$baseRaw/t3unlock_bridge.py" -OutFile $bridgePath -UseBasicParsing
    }
    if (-not (Test-Path $selfScriptPath)) {
        Invoke-WebRequest -Uri "$baseRaw/start_bridge.ps1" -OutFile $selfScriptPath -UseBasicParsing
    }
}

# 4. Auto-register user-level t3unlock:// protocol (no admin needed) for 1-click browser Start Server
if ($selfScriptPath -and (Test-Path $selfScriptPath)) {
    try {
        $baseKey = 'HKCU:\Software\Classes\t3unlock'
        $cmdKey  = "$baseKey\shell\open\command"
        $expectedCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$selfScriptPath`""
        $curCmd = (Get-ItemProperty -Path $cmdKey -Name '(Default)' -ErrorAction SilentlyContinue).'(Default)'
        if ($curCmd -ne $expectedCmd) {
            New-Item -Path $cmdKey -Force | Out-Null
            Set-ItemProperty -Path $baseKey -Name '(Default)' -Value 'URL:T3Unlock Local Bridge Protocol'
            New-ItemProperty -Path $baseKey -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
            Set-ItemProperty -Path $cmdKey -Name '(Default)' -Value $expectedCmd
            Write-Host "[*] Registered t3unlock:// browser protocol -> $selfScriptPath" -ForegroundColor Cyan
        }
    } catch {}
}

# 5. Launch bridge detached & verify it comes online
Write-Host "[*] Starting T3Unlock Bridge using $pyExe ..." -ForegroundColor Cyan
$argList = @($pyArgsPrefix + @("`"$bridgePath`"", '--port', '8765'))
Start-Process -FilePath $pyExe -ArgumentList $argList -WindowStyle Hidden

$online = $false
for ($i = 0; $i -lt 16; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $res = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/api/health' -TimeoutSec 1
        if ($res.status -eq 'ok') {
            Write-Host "[OK] T3Unlock Bridge is ONLINE (PID $($res.pid)) at http://127.0.0.1:8765" -ForegroundColor Green
            $online = $true
            break
        }
    } catch {}
}

if (-not $online) {
    Write-Error "Bridge process started but http://127.0.0.1:8765/api/health did not respond within 4s."
    exit 1
}
