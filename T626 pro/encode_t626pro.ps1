<#
.SYNOPSIS
    True Router T626 Pro decoded_config.xml Encoder (PowerShell)
    Encode config XML back into an encrypted romfile.cfg backup.

.DESCRIPTION
    Supports Drag & Drop, interactive prompt, and command-line arguments.
    Works natively on Windows PowerShell 5.1 and PowerShell 7+.

.NOTES
    Original T626 Pro XML-to-romfile.cfg encoder contributed by https://github.com/ohmza
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Path,

    [Parameter(Position = 1)]
    [string]$OutputCfg
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$startedInteractive = [string]::IsNullOrWhiteSpace($Path)

if ($startedInteractive) {
    if (Test-Path -LiteralPath "decoded_config.xml" -PathType Leaf) {
        $Path = "decoded_config.xml"
    }
    else {
        Write-Host "==================================================" -ForegroundColor Cyan
        Write-Host "       True T626 Pro Config XML Encoder       " -ForegroundColor Cyan
        Write-Host "==================================================" -ForegroundColor Cyan
        $inputPath = Read-Host "Drag & drop your decoded_config.xml here and press Enter"
        $Path = if ($null -ne $inputPath) { $inputPath.Trim().Trim('"').Trim("'") } else { "" }
    }
}
else {
    $Path = $Path.Trim().Trim('"').Trim("'")
}

if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    Write-Host "`n[-] Error: File not found: '$Path'" -ForegroundColor Red
    if ($startedInteractive -and -not [Console]::IsInputRedirected) {
        Read-Host "`nPress Enter to exit..."
    }
    return
}

$resolvedPath = (Resolve-Path -LiteralPath $Path).Path
Write-Host "`n[*] Reading and encoding: $resolvedPath ..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($OutputCfg)) {
    $OutputCfg = Join-Path (Split-Path -Parent $resolvedPath) "romfile.cfg"
}
else {
    $cleanOut = $OutputCfg.Trim().Trim('"').Trim("'")
    $OutputCfg = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($cleanOut)
}

try {
    # 1. Read XML bytes, strip UTF-8 BOM if present, and normalize CRLF -> LF (matches router format)
    [byte[]]$rawBytes = [System.IO.File]::ReadAllBytes($resolvedPath)
    $startIdx = 0
    if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
        $startIdx = 3
    }

    $ms = New-Object System.IO.MemoryStream($rawBytes.Length)
    for ($i = $startIdx; $i -lt $rawBytes.Length; $i++) {
        if ($rawBytes[$i] -eq 0x0D -and ($i + 1) -lt $rawBytes.Length -and $rawBytes[$i + 1] -eq 0x0A) {
            continue
        }
        $ms.WriteByte($rawBytes[$i])
    }
    [byte[]]$buf = $ms.ToArray()
    $ms.Dispose()

    # 2. XML to Standard Base64
    $b64 = [System.Convert]::ToBase64String($buf)
    $bufe = [System.Text.Encoding]::ASCII.GetBytes($b64)
    $len = $bufe.Length

    # 3. Standard Base64 -> Firmware Custom Base64 Alphabet
    $customAlpha = "edcbaZYXWVUTSRQPONMLKJIHGFEDCBA+9876543210zyxwvutsrqponmlkjihgf/"
    $stdAlpha    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    [byte[]]$mapE = New-Object 'byte[]' 256
    for ($i = 0; $i -lt 256; $i++) { $mapE[$i] = [byte]$i }
    for ($i = 0; $i -lt $stdAlpha.Length; $i++) {
        $s = [byte][char]$stdAlpha[$i]
        $c = [byte][char]$customAlpha[$i]
        $mapE[$s] = $c
    }

    for ($i = 0; $i -lt $len; $i++) {
        $bufe[$i] = $mapE[$bufe[$i]]
    }

    # 4. Obfuscation loop (inverse of 6-byte stride inversion & modulo XOR)
    $r1 = 0
    $r8 = 3

    while ($r1 -lt $len) {
        if ($r1 % 9 -eq 0) {
            $bufe[$r1] = [byte](((-bnot $bufe[$r1]) -bxor 0x75) -band 0xFF)
            if ($r8 -lt $len) {
                $bufe[$r1 + 1] = [byte](((-bnot $bufe[$r1 + 1]) -bxor 0x7B) -band 0xFF)
                $bufe[$r1 + 3] = [byte](((-bnot $bufe[$r1 + 3]) -bxor 0x77) -band 0xFF)
            }
        }
        elseif ($r1 % 12 -eq 0) {
            $bufe[$r1] = [byte](((-bnot $bufe[$r1]) -bxor 0x53) -band 0xFF)
            if ($r8 -lt $len) {
                $bufe[$r1 + 1] = [byte](((-bnot $bufe[$r1 + 1]) -bxor 0x77) -band 0xFF)
                $bufe[$r1 + 3] = [byte](((-bnot $bufe[$r1 + 3]) -bxor 0x5B) -band 0xFF)
            }
        }
        $r1 += 6
        $r8 += 6
    }

    [System.IO.File]::WriteAllBytes($OutputCfg, $bufe)
    Write-Host "[+] Encoded CFG saved to: $OutputCfg" -ForegroundColor Green
}
catch {
    Write-Host "`n[-] Error during encoding: $_" -ForegroundColor Red
}

if ($startedInteractive -and ($Host.Name -match "Console" -or -not $env:PSExecutionPolicyPreference) -and -not [Console]::IsInputRedirected) {
    Read-Host "Press Enter to exit..."
}
