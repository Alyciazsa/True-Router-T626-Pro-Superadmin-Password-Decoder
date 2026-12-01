$ErrorActionPreference = 'Stop'

# 1. If bridge is already running on 127.0.0.1:8765, exit cleanly
try {
    $res = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/api/health' -TimeoutSec 1
    if ($res.status -eq 'ok') {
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
    Write-Error "Python 3 not found. Please install Python 3 from python.org."
    exit 1
}

# 3. Locate t3unlock_bridge.py (local folder first, then %LOCALAPPDATA%\T3Unlock_AIO)
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { '' }
$bridgePath = if ($scriptDir) { Join-Path $scriptDir 't3unlock_bridge.py' } else { '' }

if (-not $bridgePath -or -not (Test-Path $bridgePath)) {
    $appDir = Join-Path $env:LOCALAPPDATA 'T3Unlock_AIO'
    if (-not (Test-Path $appDir)) { New-Item -ItemType Directory -Path $appDir -Force | Out-Null }
    $bridgePath = Join-Path $appDir 't3unlock_bridge.py'
    if (-not (Test-Path $bridgePath)) {
        $rawUrl = 'https://raw.githubusercontent.com/Alyciazsa/True-Router-T626-Pro-Superadmin-Password-Decoder/main/AIO/t3unlock_bridge.py'
        Invoke-WebRequest -Uri $rawUrl -OutFile $bridgePath -UseBasicParsing
    }
}

# 4. Launch bridge detached
$argList = @($pyArgsPrefix + @("`"$bridgePath`"", '--port', '8765'))
Start-Process -FilePath $pyExe -ArgumentList $argList -WindowStyle Hidden
