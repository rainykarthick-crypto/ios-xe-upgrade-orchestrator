# Security review — IOS-XE Upgrade Orchestrator

This file records what the executable is, what it does on the network, and how
to verify a delivered copy. It is written to answer an antivirus or SmartScreen
warning, not to replace a proper security review.

## What the binary is

`IOSXE-Upgrade-Orchestrator.exe` is a PyInstaller one-file build of the source
in this repository:

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

The build is deterministic from this tree for a given Python and PyInstaller
version; the repository history is the provenance record. The binary embeds a
Windows version resource (product name, file version, original filename) and
is built without UPX compression, both of which reduce heuristic flags.

## Verify a delivered copy

```powershell
Get-FileHash .\IOSXE-Upgrade-Orchestrator.exe -Algorithm SHA256
Get-AuthenticodeSignature .\IOSXE-Upgrade-Orchestrator.exe | Format-List
```

`SHA256SUMS.txt` next to the executable carries the expected hash. The binary
is **Authenticode-signed** with the internal code-signing certificate
`CN=Karthick Raja Internal Code Signing` (issued by `CN=Karthick Raja Internal
Code Signing Root CA`, SHA-256, timestamped). On machines that trust that
internal CA, Windows shows the publisher and SmartScreen does not warn.
Machines that do not trust the CA yet report "Unknown publisher": import
`InternalCodeSigning\InternalCodeSigningRootCA.cer` into Trusted Root
Certification Authorities and `InternalCodeSigningLeaf.cer` into Trusted
Publishers (see `InternalCodeSigning/README.md`). `Get-AuthenticodeSignature`
reports `Valid` where the CA is trusted.

To scan with Microsoft Defender:

```powershell
Start-MpScan -ScanType CustomScan -ScanPath .\IOSXE-Upgrade-Orchestrator.exe
```

To report a false positive:

<https://www.microsoft.com/en-us/wdsi/filesubmission>

### SmartScreen on a downloaded release

SmartScreen reads the Mark-of-the-Web that a browser attaches to the file. For
a file you have verified, remove the mark before running it:

```powershell
Unblock-File .\IOSXE-Upgrade-Orchestrator.exe
Get-FileHash .\IOSXE-Upgrade-Orchestrator.exe -Algorithm SHA256   # must match SHA256SUMS.txt
```

The release also ships a ZIP. Files extracted from a ZIP are normally not
marked, so the "Windows protected your PC" dialog does not appear. Use the ZIP
for distribution to colleagues.

Signing is the permanent fix and `build.ps1` does it automatically through
`sign-exe.ps1`: it uses the internal code-signing certificate installed in
`Cert:\CurrentUser\My` (thumbprint `075900A087E0AA0F91E187316F4F7E237B7AACEA`),
or a certificate named by `$env:SIGN_CERT` / `$env:SIGN_PFX` +
`$env:SIGN_PFX_PASSWORD`, and rewrites `SHA256SUMS.txt` after signing:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

## Network behaviour

| Direction | Port | Purpose |
|---|---|---|
| Inbound | 8080/tcp | Web UI, bound to 127.0.0.1 unless `--host` is given |
| Inbound | 69/udp | TFTP server for image pulls and config uploads (configurable) |
| Inbound | 21/tcp | FTP server for image pulls and config uploads (configurable) |
| Inbound | 2022/tcp | SCP collector, off unless started (configurable) |
| Outbound | 22/tcp | SSH to the switches named in the inventory |
| Outbound | operator URL | Only if a webhook URL is configured in Settings |

There is no telemetry, no analytics, no auto-update and no vendor endpoint in
the binary. The only URL string embedded in the executable is the
`schemas.microsoft.com` XML namespace that PyInstaller's manifest uses.

Child processes started by the tool: `ping.exe` (reachability checks) and
`pscp.exe` (bundled PuTTY SCP, only as a fallback when the native SCP client
fails).

## Data handling

- SSH, enable, FTP and SCP credentials live in memory and are never written to
  disk.
- Running-config backups and reports are written under the workspace folder
  next to the executable.
- Nothing is uploaded anywhere except to the switches and to a webhook URL the
  operator configures.

## Upload surface (config backups)

The FTP and TFTP servers accept **config uploads only**:

- FTP requires the configured username and password; TFTP has no
  authentication by protocol design, so expose it only on the switch
  management VLAN.
- Only `.cfg` files are accepted, only the base file name is used, and the
  size is capped at 16 MB.
- Files land in `backups/incoming`, are written to a `.part` file first, and
  are only used after they parse as a configuration (header and `end`
  present). They are never executed.

## Recommendation

For internal distribution, either code-sign the executable with an
organisation certificate, or distribute it as source plus a pinned
`requirements.txt` and run `python app.py`. Both remove the unsigned-binary
warning; the second also makes the running code reviewable line by line.
