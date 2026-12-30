# SOURCE MIGRATION MATRIX

Phase 0 audit — **2026-12-02**. Statuses refreshed after the USB and listener
deliveries.

Every row maps one feature found in a reference source to its treatment in
LULZ?. Nothing here was executed: the reference files were read for behaviour
only, and no reference code, asset or string was copied into the binary.

## 0. Locating the supplied sources

The prompt names two files: *the CybeRoss Python launcher* and *roy's Multi Tool*
(`multitool.bat`). Neither was attached to the request and neither exists at the
repository root. Both were found, unmodified, inside the reference collection:

| supplied file | actual path (outside this repository) | size |
|---|---|---|
| CybeRoss python launcher | `Payloads/Cybersecurity-tools/Cybersecurity-tools/programs/img/cybeross_launcher.py` | 35,658 B, 758 lines |
| roy's Multi Tool | `Payloads/Cybersecurity-tools/Cybersecurity-tools/programs/img/multitool.bat` | 26,881 B, 1,047 lines |

Related files in the same reference folder, used to decide what each menu item
actually does: `multitool_fixed.bat` (10,879 B) and `multitool_launcher.ps1`
(20,692 B) are later PowerShell/batch variants of the same menu; `launch.bat`
and `bruteforce.bat` sit beside them, and `cybeross_launcher.bat`/`cybeross_fixer.bat`
(in `Cybersecurity-tools/Cybersecurity-tools/`) are the bootstrap scripts.
The 62 payload scripts the launcher calls live in
`programs/img/` (125 `.py`) and `programs/config/config-py/RedTiger-Tools-6.6/Program/`
(62 `.py`, listed and sampled individually).

If you meant a *different* CybeRoss launcher than `cybeross_launcher.py`, supply
the file and the affected rows will be re-audited. **No reference file was
modified, moved or deleted.**

## 1. How the reference sources behave

`multitool.bat` is a `goto`-driven batch menu with 27 numbered entries, gated by
a hardcoded password (`Adminstrator`, with a second hardcoded password on item 2).
Each entry is one of: a read-only information dump (`netstat`, `ipconfig`,
`tasklist`, `reg query`), a Windows configuration change (`sc config`,
`dism`, `netsh advfirewall`), a destructive action (`del /s %temp%\*`), a brute
force (`net use` password loop), a credential dump (`netsh wlan ... key=clear`),
a people-search (`deepsearch`), or a third-party binary invocation
(`nmap`, `curl`, `tshark`, `python RedTiger.py`). There is no error handling, no
scope, and no result structure — output is redirected to ad-hoc `.txt` files.

`cybeross_launcher.py` is a colourised four-panel terminal menu that dispatches
either to a `goto` label in `multitool.bat` (by writing a temporary `.bat` wrapper
and starting `cmd.exe /k`), to a Python script in `programs/img`, or to an inline
routine. Its `SYSTEM`, `NETWORK`, `WEB`, `OSINT` panels are the catalogue of
capability classes the reference collection claims.

Reusable design ideas, adopted as concepts only: categorised capability panels,
grouped Windows/network/web/OSINT work, and a banner/intro. Nothing else is reused.

## 2. Migration matrix

Status keys: **COMPLETE** (native Rust, tested), **PARTIAL** (native but
incomplete), **MIGRATION-TARGET** (scheduled in this upgrade), **EXCLUDED**
(refused by policy), **SOURCE_REQUIRED** (source missing, must not be invented),
**REFERENCE-ONLY** (idea used, no code).

### 2.1 Multi Tool — Windows auditing

| # | original feature | source availability | original behaviour | new Rust module | dependencies | status | tests | outstanding issues |
|---|---|---|---|---|---|---|---|---|
| W1 | `[11] System Recon / Info Gathering` | present (`sr/igs`) | `systeminfo`, `ipconfig /all`, `netstat -ano`, `tasklist` into one `.txt` | `system.info` | sysinfo | COMPLETE | `system.rs` + self-test job 0 | no scheduled-task capture (covered by E5) |
| W2 | `[4] Check Uptime` | present (`uptime`) | WMIC last boot, PowerShell timespan, warn over 480 min | `system.info` (uptime row), dashboard | sysinfo | COMPLETE | self-test assertions | threshold not configurable |
| W3 | `[7] Audit User Accounts and Privileges` | present (`auaap`) | `net user`, `net localgroup administrators`, `net localgroup "Remote Desktop Users"` | `system.accounts` | `netapi32` + `advapi32` | COMPLETE | local users, SID-labelled group membership, flags and password age | read-only; no privilege escalation |
| W4 | `[6] USB Device History` | present (`udhc`) | `reg query HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` | `system.usb_history` | winreg | COMPLETE | parsed class/instance keys; vendor, product, serial and friendly name; read-only | reading `USBSTOR` may require elevation; no current-attachment claim |
| W5 | `[5] Network Configuration Backup` | present (`ncbs`) | `ipconfig /all`, `route print`, `netsh ip show config` into `network_config.txt` | `system.netconfig` | `iphlpapi` (`GetAdaptersAddresses` / `GetIpForwardTable2`) + sysinfo | COMPLETE | adapter, DNS, DHCP and IPv4/IPv6 route snapshot; joined by interface index; read-only | no `netsh` backup/restore file; writes no configuration |
| W6 | `[8] Basic Windows Hardening` | present (`bwhs`) | **changes the OS**: disables RemoteRegistry, removes SMBv1, enables firewall | `system.posture` + `system.hardening` (read-only) | winreg | PARTIAL — read/advice side complete, **write side deliberately absent** | `winaudit.rs`/`hardening.rs` tests + self-test jobs 13/19 | write actions remain unapproved; the reviewed design is `docs/DESTRUCTIVE_WRITE_REVIEW.md` |
| W7 | `[9] Malware Triage` | present (`mts`) | `wmic startup`, `tasklist`, `schtasks` into three files | `system.services`, `system.tasks`, `system.processes` | winreg, task XML reader, sysinfo | COMPLETE | startup/autorun and scheduled-task tests + self-test jobs 17/28 | read-only; no matching engine |
| W8 | `[10] Open Ports and Active Connections` | present (`cfopaac`) | `netstat -an | find LISTENING` | `network.listeners` | `GetExtendedTcpTable`/`GetExtendedUdpTable` | PARTIAL | TCP listeners + UDP endpoints with PID/process for IPv4 and IPv6 | established connections and service identification are not included |
| W9 | `[12] RDP Status Checker` / `[13] RDP enabled` | present (`rsc`) | `reg query ...\Terminal Server /v fDenyTSConnections` | `system.posture` (RDP row) | winreg | COMPLETE | `winaudit.rs` posture test | NLA and port not yet reported |
| W10 | `[15] Account Lockout / failed logins` | present (`Alc`) | `wevtutil qe Security EventID=4625` | `system.events`, `system.lockout` | `wevtapi`, `netapi32` | COMPLETE | 4625 triage + `NetUserModalsGet` threshold/duration/window tests | Security-log read needs elevation; it reports, not fails |
| W11 | `[16] DNS Settings Checker` | present (`dsc`) | `ipconfig /all | findstr DNS Servers` | `network.dns` (resolver read) | winreg / GetAdaptersAddresses | PARTIAL | dns tests | per-interface server list not surfaced |
| W12 | `[14] Process Killer` | present (`pk`) | `taskkill /f /im <name>` | — | — | EXCLUDED | — | destructive; process inventory is delivered read-only |
| W13 | `[1] Start Cleanup` | present (`cleanup`) | `del /s /q %temp%\*`, `rd /s /q %temp%`, `Clear-RecycleBin -Force` | — | — | EXCLUDED | — | destructive and unrecoverable; a read-only *temp-dir size report* is the lawful analogue and already exists inside `system.audit` |
| W14 | password gate on the menu | present | hardcoded `Adminstrator` / `admin123123` | — | — | EXCLUDED | — | a hardcoded shared secret is not an access control; LULZ? uses explicit scope authorisation instead |

### 2.2 Multi Tool — network

| # | original feature | source availability | original behaviour | new Rust module | dependencies | status | tests | outstanding issues |
|---|---|---|---|---|---|---|---|---|
| N1 | `[2] Show IP Config` (inline `ipcfg`) | present | `ipconfig`, `netsh wlan show interfaces` | `network.interfaces` | sysinfo | COMPLETE (wired view); Wi-Fi detail PARTIAL | `network.rs` test | radio name/SSID not surfaced |
| N2 | `[10] LISTENING inventory` | present | see W8 | `network.listeners` | iphlpapi | COMPLETE | TCP/UDP socket tests + self-test | established connections are a separate, read-only gap |
| N3 | `[19] Port Scan on a Target Host` | present (`nmap2`) | external `nmap -p 1-1000` | `network.port_scan` | native tokio connect | COMPLETE | `scan.rs` tests + `parse_ports` | scope-checked (see D2) |
| N4 | `[18] nmap for Multiple Hosts` | present (`nmap1`) | loops `nmap -Pn` over `targets.txt` | `recon.sweep` | tokio TCP connect | COMPLETE | sweep parsing/authorization tests + self-test job 21 | bounded explicit list, every line scope-checked |
| N5 | `[20] Scan a Local Subnet` | present (`nmap3`) | `nmap -sn <range>` | `recon.hosts` | tokio TCP connect | COMPLETE | CIDR/offset/bounds tests + self-test job 20 | /24 or narrower; no ping/SYN/UDP and no implicit expansion |
| N6 | `[23] Ping sweep` | present (`ps`) | **hardcoded** `192.168.1.0/24`, 254 pings | `recon.hosts` (same as N5) | — | COMPLETE | same tests as N5 | the hardcoded network was removed; the CIDR must be entered and authorized |
| N7 | `[21] FTP anonymous login` | present (`ftp`) | interactive `ftp -A <ip>` client | `recon.banners` | native tokio | COMPLETE for greeting; login EXCLUDED | banner reply tests + self-test job 22 | reports the greeting only; sends no USER/PASS and performs no authentication |
| N8 | `[22] FTP normal login` | present (`ftp1`) | interactive `ftp <ip>` **with operator credentials** | `enum.ftp` metadata only | — | PARTIAL → EXCLUDED for credentials | — | login with supplied credentials is credential use; only anonymous metadata inspection is migrated |
| N9 | `[3] SMB brute force` | present (`smb`) | `net use` password loop from a wordlist | — | — | EXCLUDED | — | password brute force is prohibited |
| N10 | `[29] IP puller` | present (`puller`) | `api.ipify.org` + `tshark` STUN capture | outbound-address probe | existing `core::probe` | COMPLETE (public IP via NAT detection), capture EXCLUDED | probe tests | `tshark` dependency and packet capture not reproduced |
| N11 | `[27] website Info` | present (`websiteInfo`) | ping for IP, `curl` for status, whoisjson + ipinfo APIs, 1-1000 PS port scan | `web.site_report` (composes existing modules) | `net/http`, `net/dns`, `net/tls` | COMPLETE | section/URL-splitting tests + online self-test | no third-party whois/IP lookup; passive sections only |

### 2.3 Multi Tool — web / OSINT

| # | original feature | source availability | original behaviour | new Rust module | dependencies | status | tests | outstanding issues |
|---|---|---|---|---|---|---|---|---|
| B1 | `[24] Simple Directory Brute Forcer` (`data-breacher`) | present | `curl` every wordlist entry, keep `200` | `web.discovery` | `net/http`, fixed structural list | COMPLETE | list/normalization tests + online self-test | bounded paths only; no parameters, forms or authentication |
| B2 | `[26] deep search` (username checker) | present (`deepsearch`) | `curl` 9 social networks for a username | — | — | EXCLUDED | — | people search on private individuals (doxxing-adjacent) |
| B3 | `[28] CYBER-infeltrisheion` (`d0x`) | present | launches `RedTiger.py` (62 payloads: stealers, RATs, doxxing) | — | — | EXCLUDED | — | whole-catalogue launch is not a feature; individual lawful capabilities migrated below |
| B4 | web inspection (headers/TLS/tech/cookies/robots/sitemap) | RedTiger `Website-Info-Scanner.py`, `websitescan.py` | one `requests.get`, print headers/stack | `web.headers`, `web.tls`, `web.fingerprint`, `web.site_audit` | rustls, x509-parser, own HTTP client | COMPLETE | `web.rs`, `surface.rs` tests | cookie attribute coverage partial |
| B5 | link/URL harvesting | RedTiger `Website-Url-Scanner.py` | recursive same-domain crawl of `a/link/script/img/iframe/form` | `web.links` | own HTML scan | COMPLETE | same-origin/depth-limit tests + online self-test | no unbounded crawl |
| B6 | vulnerability indicator scan | RedTiger `Website-Vulnerability-Scanner.py` | sends ~40 SQLi strings and looks for error text | `web.indicators` | existing web modules | COMPLETE, **redesigned** | indicator tests + online self-test | sends **no** injection payload; reports observations, never a confirmed vulnerability |
| B7 | `[17] Wi-Fi password dumper` | present (`wpd`) | `netsh wlan show profile key=clear` | — | — | EXCLUDED | — | credential extraction |
| B8 | bonus: `Ip-Lookup`, `Ip-Scanner`, `Ip-Pinger`, `Email-Lookup`, `Phone-Number-Lookup`, `Get-Image-Exif`, `ccvalidator`, `ibangenerator` | present in RedTiger / `programs/img` | IP-api geolocation, ping CLI, email/SMS info, EXIF dump, card/IBAN validation | `recon.ip`, `recon.email`, `recon.phone`, `analysis.exif`, `analysis.identifiers` | own DNS/HTTP | COMPLETE | 12 tests across `recon.rs`/`forensics.rs` | third-party geolocation deliberately not used |

### 2.4 CybeRoss launcher

| # | original feature | source availability | original behaviour | new Rust module | dependencies | status | tests | outstanding issues |
|---|---|---|---|---|---|---|---|---|
| C1 | categorised capability panels | present (`CATEGORIES`) | four colour panels, key-driven navigation | 14-area workspace rail + Category filter in Module Explorer | egui | COMPLETE | 30-frame capture harness | categories are now task areas, not colour panels |
| C2 | banner / intro animation | present (`WING_*` ASCII frames, glitch intro) | animated butterfly + glitch intro | `animation::mask` identity carrier | egui, `assets/mask.png` | COMPLETE (different identity, as specified) | `mask.rs`/`texture.rs` tests | single-frame ASCII assets not reused |
| C3 | dispatch to `.bat` labels via temporary wrapper + `cmd /k` | present (`run_tool`) | writes a temp `.bat` and runs it | — | — | EXCLUDED by architecture | — | the application never executes BAT/CMD/PowerShell |
| C4 | dispatch to Python scripts | present | `subprocess.run([python, script])` | — | — | EXCLUDED by architecture | — | no Python runtime, by requirement |
| C5 | 56 menu entries across 4 panels | present | catalogue | see W1-W14, N1-N11, B1-B8 | — | see above | — | 32 complete, 4 partial, 9 excluded |

### 2.5 Features named in the upgrade brief with no source anywhere

These were requested but do not exist in either supplied file, in `multitool_fixed.bat`,
`multitool_launcher.ps1`, or in the RedTiger catalogue. They must be **designed**,
not "migrated".

| # | feature | source availability | status |
|---|---|---|---|
| X1 | SSH service metadata | none | COMPLETE — `recon.banners`, version and KEXINIT algorithms |
| X2 | SMB service metadata / configuration inspection | only the brute force (N9) | COMPLETE — SMB2 NEGOTIATE dialects/signing and SMB1 detection, **no authentication** |
| X3 | DNS record inspection beyond the existing resolver | none | COMPLETE — A/AAAA/MX/TXT/NS/CNAME/PTR/SOA; AXFR excluded |
| X4 | Lab session / HTB workflow | none | COMPLETE — persistent sessions, planned targets, objectives, platform labels and CIDR presets |
| X5 | Evidence manager | none | COMPLETE — seal, SHA-256 ledger, verify, copy path |
| X6 | SQLite persistence and migrations | none | COMPLETE — schema v1 + v2 presets, WAL, foreign keys, retention |
| X7 | Professional report | partial (`.txt` dumps only) | COMPLETE — HTML + JSON + CSV + PDF, escaped and script-free HTML |
| X8 | Learning center | none | COMPLETE — fourteen area guides, authored module notes and deep links |

## 3. Counts

Counted mechanically from the 46 matrix rows (38 migrated features + 8 design
rows), with statuses refreshed after the final delivery:

| disposition | count | rows |
|---|---|---|
| COMPLETE — native and verified | 32 | W1-W5, W7, W9, W10; N1-N7, N10, N11; B1, B4-B6, B8; C1, C2; X1-X8 |
| PARTIAL — native, deliberately incomplete | 4 | W6 (write side), W8 (established connections), W11 (per-interface DNS view), N8 (credential login excluded) |
| MIGRATION-TARGET — remaining | 0 | all scheduled rows are implemented or excluded |
| EXCLUDED by security or architecture policy | 9 | W12, W13, W14, N9, B2, B3, B7, C3, C4 |
| catalogue row (summarises the others) | 1 | C5 |
| SOURCE_REQUIRED | **0** — every referenced file was located | — |

## 4. Files preserved

Nothing under `Payloads/` outside `LULZ/` was written. The reference collection
remains byte-identical; only read operations were performed against it.