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

if ($env:SIGN_CERT -and (Test-Path "dist\IOSXE-Upgrade-Orchestrator.exe")) {
    Write-Host "Signing with certificate $env:SIGN_CERT..."
    signtool sign /sha1 $env:SIGN_CERT /fd SHA256 `
        /tr http://timestamp.digicert.com /td SHA256 `
        "dist\IOSXE-Upgrade-Orchestrator.exe"
}

if (Test-Path "dist\IOSXE-Upgrade-Orchestrator.exe") {
    Write-Host ("Built dist\IOSXE-Upgrade-Orchestrator.exe  ({0:N1} MB)" -f ((Get-Item "dist\IOSXE-Upgrade-Orchestrator.exe").Length / 1MB))
} else {
    throw "Build failed: dist\IOSXE-Upgrade-Orchestrator.exe not found"
}
