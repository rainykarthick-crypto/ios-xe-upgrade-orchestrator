$ErrorActionPreference = "Stop"

Write-Host "Installing build dependencies..."
python -m pip install --upgrade pyinstaller
python -m pip install -r requirements.txt

Write-Host "Building IOSXE-Upgrade-Orchestrator.exe..."
python -m PyInstaller --noconfirm --clean --onefile --console --name IOSXE-Upgrade-Orchestrator `
    --add-data "static;static" `
    --add-data "tools;tools" `
    --exclude-module tkinter `
    --exclude-module unittest `
    --exclude-module pydoc `
    --exclude-module doctest `
    --version-file "version_info.txt" `
    --noupx `
    --hidden-import orchestrator `
    --hidden-import tftp_server `
    --hidden-import ftp_server `
    --hidden-import scp_server `
    --collect-all paramiko `
    --collect-all cryptography `
    --collect-all netmiko `
    --collect-all openpyxl `
    app.py

$exe = "dist\IOSXE-Upgrade-Orchestrator.exe"
if (-not (Test-Path $exe)) {
    throw "Build failed: $exe not found"
}

$signScript = Join-Path $PSScriptRoot "sign-exe.ps1"
$certAvailable = $false
if ($env:SIGN_CERT -or $env:SIGN_PFX) {
    $certAvailable = $true
} else {
    $existing = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey })
    if ($existing.Count -gt 0) { $certAvailable = $true }
}
if ($certAvailable) {
    & $signScript -Path $exe
} else {
    Write-Warning "Executable is unsigned: SmartScreen shows 'Unknown publisher' and Cortex XDR may flag it."
    Write-Warning "Provide a code-signing certificate (see sign-exe.ps1) and rebuild to fix this permanently."
}

$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath (Join-Path $PSScriptRoot "SHA256SUMS.txt") -Value ("{0}  IOSXE-Upgrade-Orchestrator.exe" -f $hash) -Encoding ASCII

Write-Host ("Built {0}  ({1:N1} MB)" -f $exe, ((Get-Item -LiteralPath $exe).Length / 1MB))
Write-Host "SHA256SUMS.txt updated."
