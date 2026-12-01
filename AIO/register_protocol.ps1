$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot 'start_bridge.ps1'
if (-not (Test-Path $scriptPath)) {
    Write-Error "Missing $scriptPath"
    exit 1
}

$baseKey = 'HKCU:\Software\Classes\t3unlock'
$cmdKey  = "$baseKey\shell\open\command"

New-Item -Path $cmdKey -Force | Out-Null
Set-ItemProperty -Path $baseKey -Name '(Default)' -Value 'URL:T3Unlock Local Bridge Protocol'
New-ItemProperty -Path $baseKey -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null

$cmdValue = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`""
Set-ItemProperty -Path $cmdKey -Name '(Default)' -Value $cmdValue

Write-Host "[OK] Registered t3unlock:// protocol handler -> $scriptPath" -ForegroundColor Green
