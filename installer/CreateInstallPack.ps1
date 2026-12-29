param(
    [switch]$IncludeLocalDpapiKeys
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$outPublic = Join-Path $root "dist\NYX404SecurityScanner-GitHub-Pack"
$zipPublic = Join-Path $root "dist\NYX404SecurityScanner-v1.0.0-Win64.zip"

New-Item -ItemType Directory -Force -Path $outPublic | Out-Null
Copy-Item ".\build\NYX404Setup.exe" $outPublic -Force
Copy-Item ".\build\NYX404Scanner.exe" $outPublic -Force
Copy-Item ".\README.md" $outPublic -Force

if (Test-Path $zipPublic) { Remove-Item $zipPublic -Force }
Compress-Archive -Path "$outPublic\*" -DestinationPath $zipPublic -Force
Write-Host "Created GitHub-safe Install Pack: $zipPublic"

if ($IncludeLocalDpapiKeys) {
    $outPrivate = Join-Path $root "dist\NYX404SecurityScanner-Private-Local-Pack"
    New-Item -ItemType Directory -Force -Path $outPrivate | Out-Null
    Copy-Item ".\build\NYX404Setup.exe" $outPrivate -Force
    Copy-Item ".\build\NYX404Scanner.exe" $outPrivate -Force
    Copy-Item ".\README.md" $outPrivate -Force

    $appDir = Join-Path $env:LOCALAPPDATA "NYX404"
    $vtBin = Join-Path $appDir "vt_key.bin"
    $acBin = Join-Path $appDir "abuse_key.bin"

    Add-Type -AssemblyName System.Security
    $seed = [ordered]@{}
    if (Test-Path $vtBin) {
        $rawVt = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($vtBin), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        $seed["vtApiKey"] = [System.Text.Encoding]::UTF8.GetString($rawVt)
    }
    if (Test-Path $acBin) {
        $rawAc = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($acBin), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        $seed["abuseChKey"] = [System.Text.Encoding]::UTF8.GetString($rawAc)
    }
    $seed | ConvertTo-Json | Set-Content -Path (Join-Path $outPrivate "nyx404_keys.json") -Encoding UTF8
    Write-Host "Created Private Local Install Pack (with auto-enabled keys, DO NOT upload to public GitHub): $outPrivate"
}
