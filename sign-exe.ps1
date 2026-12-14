<#
.SYNOPSIS
Signs built executables with an Authenticode code-signing certificate (SHA-256 + timestamp).

.DESCRIPTION
Uses the built-in Set-AuthenticodeSignature cmdlet, so signtool.exe / the Windows SDK is not required.
The certificate is resolved in this order:
  1. -PfxPath (or env SIGN_PFX) + -PfxPassword (or env SIGN_PFX_PASSWORD)
  2. -Thumbprint (or env SIGN_CERT) from Cert:\CurrentUser\My or Cert:\LocalMachine\My
  3. The first unexpired code-signing certificate with a private key in those stores

Why this exists: unsigned executables show "Unknown publisher" in SmartScreen and are flagged by
EDR/Antivirus heuristics (Cortex XDR "Suspicious executable detected"). Signing is the permanent fix.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File sign-exe.ps1 -Path dist\MyApp.exe
.EXAMPLE
$env:SIGN_PFX = 'C:\certs\codesign.pfx'; $env:SIGN_PFX_PASSWORD = '<pfx-password>'
powershell -ExecutionPolicy Bypass -File sign-exe.ps1 -Path dist\MyApp.exe
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,
    [string]$Thumbprint = $env:SIGN_CERT,
    [string]$PfxPath = $env:SIGN_PFX,
    [string]$PfxPassword = $env:SIGN_PFX_PASSWORD,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'

function Resolve-CodeSigningCertificate {
    if ($PfxPath) {
        if (-not (Test-Path -LiteralPath $PfxPath)) { throw "PFX file not found: $PfxPath" }
        if ($PfxPassword) {
            $secure = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
            $cert = Get-PfxCertificate -FilePath $PfxPath -Password $secure
        } else {
            $cert = Get-PfxCertificate -FilePath $PfxPath
        }
        if (-not $cert.HasPrivateKey) { throw "PFX has no private key: $PfxPath" }
        return $cert
    }

    $stores = @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')

    if ($Thumbprint) {
        $want = ($Thumbprint -replace '\s', '')
        foreach ($store in $stores) {
            $found = @(Get-ChildItem -Path $store -CodeSigningCert -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $want })
            if ($found.Count -gt 0) { return $found[0] }
        }
        throw "Code-signing certificate $want was not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My."
    }

    foreach ($store in $stores) {
        $candidates = @(Get-ChildItem -Path $store -CodeSigningCert -ErrorAction SilentlyContinue |
            Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } |
            Sort-Object NotAfter -Descending)
        if ($candidates.Count -gt 0) { return $candidates[0] }
    }

    throw @'
No code-signing certificate is available.

SmartScreen "Unknown publisher" and Cortex XDR "Suspicious executable" alerts appear because the
executable is not Authenticode-signed. Obtain an organisation code-signing certificate (internal PKI
or commercial CA) and make it available in one of these ways:

  1. Install the certificate with its private key in Cert:\CurrentUser\My, then run this script
     (it is picked up automatically), or pass -Thumbprint <thumbprint> (or set $env:SIGN_CERT).
  2. Export it as a PFX and set:
       $env:SIGN_PFX = 'C:\certs\codesign.pfx'
       $env:SIGN_PFX_PASSWORD = '<pfx-password>'
     then run this script.

For a test-only self-signed certificate trusted on this PC alone (NOT other machines):
  New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=<Your Name> Internal Code Signing' -CertStoreLocation Cert:\CurrentUser\My
'@
}

$cert = Resolve-CodeSigningCertificate
Write-Host "Using certificate: $($cert.Subject) [$($cert.Thumbprint)]"
$failed = $false

foreach ($file in $Path) {
    if (-not (Test-Path -LiteralPath $file)) { throw "File not found: $file" }
    $sig = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampUrl
    if ($sig.Status -eq 'Valid') {
        Write-Host "Signed $file OK (SHA-256, timestamped, status Valid)"
    } elseif ($sig.SignerCertificate) {
        Write-Host "Signed $file but status is $($sig.Status): certificate is not trusted on this computer." -ForegroundColor Yellow
        Write-Host "Import the certificate into Trusted Publishers (and its root into Trusted Root) on target machines, or use a publicly trusted certificate." -ForegroundColor Yellow
    } else {
        Write-Host "Signing FAILED for $file : $($sig.Status) $($sig.StatusMessage)" -ForegroundColor Red
        $failed = $true
    }
}

if ($failed) { throw 'One or more files could not be signed.' }
