# IOS-XE Upgrade Orchestrator

A local Windows application for planning, running and recording Cisco switch
firmware upgrades. It drives a fleet of Catalyst / Nexus switches over SSH,
moves the image by SCP push, TFTP pull or FTP pull, and keeps a complete
record of what changed.

Everything runs on one PC. There is no server component, no account and no
telemetry. The application ships with **no data** — an empty workspace is
created next to the executable on first run.

## Features

**Upgrade engine**
- IOS-XE install mode (`install add` / `activate` / `commit`) for Catalyst
  9200 / 9200L / 9200CX / 9300 / 9500
- Classic IOS bundle upgrades for WS-C2960X and Catalyst C1000 (boot variable,
  reload, verify, automatic rollback to the previous image)
- Stacked 2960X through `archive download-sw` over TFTP/FTP
- One-shot install by default on 17.6+: add, activate and commit in a single
  command (with or without `prompt-level none`), falling back to the staged
  add/activate/commit when the switch rejects the form; switchable in Settings
- State-driven install loop, no fixed sleeps; one command per poll
- MD5 verification, post-reboot version check, config drift detection
- An image the install CLI refuses ("not valid file") is cleared from the
  install database and flash, fetched again once, then failed with a clear
  message if the switch still rejects it
- The release a switch was running before its upgrade is recorded for every
  device, so the rollback report names the previous version
- A switch already running the target is marked VERIFIED and skipped: no image
  transfer, no reload
- The running config is written before `install add`, and an install that is
  refused for an unsaved config saves it and retries automatically
- When an inventory entry gives only an IP, the switch's own hostname from
  `show version` becomes its name and the backup file name
- A transfer that stops reporting progress for 10 minutes is abandoned and
  marked FAILED, so one dead session cannot hold the whole wave
- A device that refuses privilege 15 is skipped with a hint (NX-OS is not
  supported); after the reload the boot variable and install commit are
  checked and recorded as boot_ok / commit_ok
- Per-device retry limits and a fleet abort gate
- Upgrade a whole location, a chosen subset of devices, or a single switch
  added by hand; Fleet has a one-click Upgrade button per row

**Transfers**
- SCP push over a session tuned for bulk transfer, with the partial image
  wiped before every attempt; pscp and SFTP are fallbacks
- The switch's own SSH window is widened for the run (`ip ssh bulk-mode
  window-size` on IOS-XE, `ip ssh window-size` on classic), then reverted
- Built-in TFTP server (RFC 1350, read-only)
- Built-in FTP server (passive mode, read-only)
- **Auto** is the default method: every switch pulls over FTP (no SSH crypto
  or window in the data path), falling back to SCP push if the pull fails
- SCP collector that receives images and configs pushed from a switch
- Configurable transfer slots (default 8), install workers (default 10) and
  large-model slots

**Fleet work**
- Locations from simple `hostname=ip` files; repeated lines are collapsed, so
  a duplicated paste cannot queue the same switch twice
- Excel inventory import (any sheet with hostname / IP / location columns)
- Read-only scan of model and version
- Pre-flight image/platform compatibility check
- Compliance view: on-target percentage and end-of-sale flags
- Topology map built from **both** LLDP and CDP, drawing managed switches only;
  neighbours are matched by management IP, name and chassis MAC, so a switch
  whose LLDP name is generic still links to its inventory entry
- A neighbour that looks like a switch but is not in the inventory is drawn
  amber and dashed; clicking it offers "Add to inventory", which writes it to
  the location file and re-collects
- Stack size is read from `show switch` and shown on the node (stack ×N); one
  inventory entry per stack is enough — members need no separate line
- Connection-safe upgrade plan: access leaves first, distribution next, core
  last, with a warning for every switch that is the only path to others
- **Run this plan** on the map runs the upgrade in exactly those waves; a
  device outside the plan runs last
- Target release selector on Upgrade: the versions found in the firmware
  folder, mapped to each model family (lite/full/cat3k/classic) automatically
- Live run view: one card per selected switch with its phase, IP and elapsed
  time, plus a per-switch console. Every switch is listed as queued when the
  run starts, and switches with the same name are kept apart by IP
- Speed probe: pushes 1 MB to each switch and shows MB/s plus the ETA for that
  switch's own image
- Site audit: read-only pass over a location — reachability, privilege, model,
  version, image on disk, flash space, duplicates, on-target — on screen and
  in Excel; nothing on the switches changes
- Failure diagnostics: every failed or skipped switch gets a cause and a next
  step in the "What went wrong" panel, and the card shows the cause with the
  full error on hover
- Excel workbook for the newest run: summary sheet plus one sheet per location
- Site kit export: copies the exe, images and a location file to a site folder
  with SHA-256 checksums

**Change control**
- Windows is kept awake for the whole run (`SetThreadExecutionState`), so a
  sleeping PC cannot freeze an SSH session mid-command
- Optional approval password: a second person must type it before a run starts
- Optional change window: the run stops itself at the configured time and the
  remainder can be resumed the next window
- Resume unfinished: one button restarts every device that is not DONE in the
  newest report
- Retry or Cancel one device from its own card: retry re-runs the whole
  upgrade for that switch; cancel stops it at the next command boundary
- Wave rollback: classic switches go back to the image recorded before their
  upgrade; IOS-XE devices are reported for manual rollback
- Rollout order: switches farthest from the core first (LLDP/CDP depth from
  the pre-scan), then distribution, core last
- A wave transfers and hash-verifies every switch first, then installs in
  topology-safe groups: switches with no direct link between them reload in
  parallel, up to the install-worker count; "Simultaneous reloads" adds an
  optional hard cap
- Manual tier override per device, saved per location
- Optional change-ticket requirement
- Optional webhook notification (counts only by default)
- Config snapshots before and after each upgrade, stored as
  `backups/<location>/<ip>/<host>_<run>_pre|post.cfg`
- The pre-upgrade backup is pushed by the switch over FTP first, then TFTP,
  then SSH `show running-config`; the file is checked for a complete config
  before the device moves on, and the method used is recorded per device
- Firmware still moves by SCP push (native tuned channel, pscp fallback);
  the FTP/TFTP servers are used for image pulls and for backups, so the two
  never compete for the same SSH session
- CSV/JSON reports, rollback procedure per run

### Topology map and upgrade plan

Collect reads `show lldp neighbors detail` and `show cdp neighbors detail`
from every switch and merges the two, so a link only one protocol reports
still appears. Neighbour names are matched to the inventory by hostname,
short name and management IP, so an LLDP FQDN (`SW1.example.com`) resolves
to the inventory entry `SW1`.

The map draws switches only; access points and PCs are counted on the
switch they hang from (`+6 edge`). Hops are counted from the core. The plan
lists waves from the deepest leaf upward, because a reloading switch stops
forwarding: a switch that is the only path to others is flagged in amber,
and the core is always last. **Select** on a wave loads exactly those
switches into the Upgrade page.

### Supported targets

| Family | Image | Target | Method |
|---|---|---|---|
| Catalyst C1000 | `c1000-universalk9-mz.152-7.E13.bin` | 15.2(7)E13 | classic bundle |
| Catalyst 2960X | `c2960x-universalk9-mz.152-7.E14.bin` | 15.2(7)E14 | classic bundle |
| Catalyst 3650 / 3850 | `cat3k_caa-universalk9.16.12.14.SPA.bin` | 16.12.14 | install mode |
| Catalyst 9200 / 9200L / 9200CX | `cat9k_lite_iosxe.17.18.05.SPA.bin` | 17.18.05 | install mode |
| Catalyst 9300 / 9500 | `cat9k_iosxe.17.18.05.SPA.bin` | 17.18.05 | install mode |

Targets follow Cisco's recommended-releases pages (checked December 2026).
Any model can be overridden on the Models page.

## Requirements

The released `IOSXE-Upgrade-Orchestrator.exe` is self-contained: Windows 10/11 x64, no Python needed.

To run from source: Python 3.10+ and

```
pip install -r requirements.txt
python app.py
```

## Build

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

This produces `dist\IOSXE-Upgrade-Orchestrator.exe` with PyInstaller. `pscp.exe` is **not** committed
(see `tools/`); place a copy there before building if you want the SCP
fallback bundled. SFTP is used first and needs nothing extra.

Signing: `build.ps1` signs `dist\IOSXE-Upgrade-Orchestrator.exe` through `sign-exe.ps1` when a
code-signing certificate is available in `Cert:\CurrentUser\My` (or named by `$env:SIGN_CERT` /
`$env:SIGN_PFX` + `$env:SIGN_PFX_PASSWORD`), then rewrites `SHA256SUMS.txt`. Without a certificate
the build warns; see `SECURITY.md`.

## Run

```
IOSXE-Upgrade-Orchestrator.exe
IOSXE-Upgrade-Orchestrator.exe --port 8080 --base "D:\SwitchWorkspace"
IOSXE-Upgrade-Orchestrator.exe --host 0.0.0.0 --token <long-random-string>
IOSXE-Upgrade-Orchestrator.exe --tls-cert server.pem --tls-key server.key
```

Open <http://127.0.0.1:8080>.

On first run a `workspace` folder is created next to the executable, holding
`locations\`, `firmware\`, `backups\`, `reports\`, `logs\`, `state\` and
`collected\`.

### First steps

1. **Settings → Credentials** — SSH username, password, enable password
2. **Models → Firmware images** — upload the `.bin` / `.SPA.bin` files
3. **Models** — add any model that is not built in
4. **Fleet** — pick a location (or import Excel) and scan
5. **Upgrade** — choose locations, transfer method, optional ticket,
   run pre-flight, then start

## Ports

| Port | Service | Default |
|---|---|---|
| 8080/tcp | Web UI | 127.0.0.1 only |
| 69/udp | TFTP server | configurable |
| 21/tcp | FTP server | configurable |
| 2022/tcp | SCP collector | configurable |
| 22/tcp | outbound to switches | — |

Allow the server ports inbound only from the switch management VLAN.

## Security

- Binds to 127.0.0.1 unless `--host` is given; binding beyond loopback
  without a token prints a warning
- Set an API token before LAN exposure; HTTPS uses your own certificate
- Credentials live in memory only and are never written to disk
- Cross-origin POSTs are refused; static files are confined to the app folder
- Uploads must be `.bin` and are stored by basename
- Path traversal is rejected on every file endpoint
- FTP is plaintext — use it only on a trusted management VLAN
- Config restore is additive: it applies missing lines, never removes any

## Verification

`python smoke_test.py` drives the real server against simulated switches.

- 51 functional checks: navigation, every API, TFTP/FTP downloads, SCP
  receive, firmware upload, Excel import, manual agent counts, rollout plan,
  LLDP topology, topology map, access-before-core wave order, a run limited
  to the selected devices only, three full upgrade runs, backups by location
  and IP, site audit, diagnostics, token enforcement, keep-alive
- 84 orchestrator self-tests
- 11 security probes: traversal, upload, injection, auth, secrets, CSRF,
  headers

## Licence

Proprietary. All rights reserved. See `LICENSE`.
