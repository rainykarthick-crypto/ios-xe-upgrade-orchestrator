Place pscp.exe from the PuTTY suite in this folder before running build.ps1
if you want the SCP fallback bundled into the executable.

It is not committed to this repository: pscp.exe is distributed under the
PuTTY licence and is not ours to redistribute.

The application prefers SFTP (paramiko) for pushes; pscp is only a fallback
for hosts whose SFTP subsystem is disabled. Without pscp.exe the build still
works and SCP/TFTP/FTP upgrade methods remain available.
