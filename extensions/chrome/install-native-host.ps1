# Install the LibrePass WebAuthn native-messaging host manifest for
# Chrome / Chromium / Edge / Brave on Windows.
#
# Usage (PowerShell):
#   .\install-native-host.ps1 [-BridgeExe C:\path\to\librepass-bridge.exe]
#
# The bridge binary defaults to <repo>\target\release\librepass-bridge.exe.
# Build it first with: cargo build --release -p librepass-bridge

param(
    [string]$BridgeExe = ""
)

$ErrorActionPreference = "Stop"
$HostName = "com.librepas.webauthn_bridge"
$ExtensionId = "fohgmgfafmljgljflabfglmjihfkedbc"

if (-not $BridgeExe) {
    $BridgeExe = Join-Path $PSScriptRoot "..\..\target\release\librepass-bridge.exe"
}
if (-not (Test-Path -LiteralPath $BridgeExe)) {
    Write-Error "bridge binary not found: $BridgeExe`nBuild it with: cargo build --release -p librepass-bridge"
    exit 1
}
$BridgeExe = (Resolve-Path -LiteralPath $BridgeExe).Path

$manifestDir = Join-Path $env:LOCALAPPDATA "LibrePass\NativeMessagingHosts"
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
$manifestPath = Join-Path $manifestDir "$HostName.json"

$manifest = [ordered]@{
    name = $HostName
    description = "LibrePass WebAuthn native messaging bridge"
    path = $BridgeExe
    type = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$json = $manifest | ConvertTo-Json -Depth 5
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $json, $utf8NoBom)

$registryKeys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Chromium\NativeMessagingHosts\$HostName",
    "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName"
)
foreach ($key in $registryKeys) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
}

Write-Host "installed manifest: $manifestPath"
Write-Host "bridge binary:      $BridgeExe"
Write-Host "extension id:       $ExtensionId"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Open chrome://extensions (or edge://extensions), enable Developer mode,"
Write-Host "     choose 'Load unpacked', and select: $PSScriptRoot"
Write-Host "  2. Start LibrePass with the TCP bridge:"
Write-Host "       librepass run --transport tcp --listen 127.0.0.1:3210"
Write-Host "     or the desktop app with:"
Write-Host "       librepass-desktop --tcp 127.0.0.1:3210"
Write-Host "  3. Open the extension popup and click '重新检查' — it should report 桥接就绪."
