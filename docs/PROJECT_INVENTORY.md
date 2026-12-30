# PROJECT INVENTORY

Recursive inspection of the collection this project was built from. Each entry
records what the tool is, its original language and dependencies, and what was
done with its functionality. **No original file was modified, moved or deleted,
and no original code was executed.**

Status legend: `integrated` (reimplemented natively), `partial` (the useful,
lawful part reimplemented), `excluded` (deliberately not ported).

---

## 1. `AllHackingTools-main` (+ `AllHackingTools-main.zip`, 134 MB)

- **What:** Bash installer (`Install.sh`) plus a Python menu (`MainMenu.py`) that
  downloads and launches third-party Kali/OSINT tools. `.github/TOOLS.md` lists the
  upstream projects (Nikto, sqlmap, Routersploit, Commix, Zphisher, Sherlock,
  `SMS-Bomber-300-Free`, `Ultra-DDos`, RATs, cam "hacking", brute force, etc.).
- **Language / deps:** Bash, Python 3, apt packages, colourised `lolcat`, `toilet`.
- **Architecture:** menu-driven wrapper; no analysis engine of its own. Broken or
  unmaintained entries: many upstream repositories are deleted/renamed, and the
  menu only prints download errors.
- **Security/licensing concern:** installs and runs arbitrary remote code as the
  current user; GPL for the wrapper, mixed licences upstream.
- **Status: partial.** The information-gathering and system categories were
  re-implemented natively (system inventory, process monitoring, DNS/interface
  diagnostics, hashing). Everything offensive (RAT, DDoS, phishing builders,
  brute force, SMS bombing, XSS/SQLi automation) is excluded.

## 2. `Anonymous-master` (+ zip, 6.9 MB)

- **What:** collection of Python attack scripts: `aikura.py`, `blackhorizon.py`,
  `goldeneye.py`, `hellsec.py` (HTTP flood), `botnet.py`, `icanusbot.py` (IRC bot),
  `saphyra.py`, `sadboy.py` (flood), plus `.rar` archives.
- **Language / deps:** Python, `requests`, threading; RAR payloads.
- **Status: excluded.** All of it is denial-of-service or botnet code: it exists
  to degrade third-party services. Not reimplemented in any form.

## 3. `BlueMagicSource-main` (+ zip, 37 MB)

- **What:** leaked build of a "spoofer"/virtualiser with
  `CRACKED & LEAKED BY 0x61d` markers, tutorial videos and `saddos.rar`.
- **Language / deps:** Python `requirements.txt`, prebuilt binaries, media files.
- **Concern:** cracked/licensed software redistribution; anti-cheat evasion.
- **Status: excluded.** Redistributing cracked software or its evasion behaviour
  is not something this project will implement.

## 4. `byob-master`

- **What:** a Python post-exploitation framework with a C2 server, payload
  generator and remote-import modules (persistence, keylogger, UAC bypass, packet
  sniffer, Outlook/iCloud data access, process control). The working copy is
  populated: 32 first-party `.py` files plus a bundled virtualenv (7,899 `.py`
  including vendored packages).
- **Language / deps:** Python, Flask/Django web GUI, Docker/Wine for payloads.
- **Status: excluded.** This is a command-and-control / RAT framework: remote
  control, persistence, credential and data theft, anti-forensics.

## 5. `Cybersecurity-tools` (RedTiger v6.6 + `Cybersecurity-menu-v2`)

- **What:** a large batch/Python "framework" menu (200+ entries) and a RedTiger
  config suite: token grabbers, cookie/session stealers, "stealer", keylogger,
  RAT builder, "virus builder", phishing pages, DDoS/DoS, database dumpers,
  Discord nukers, Roblox cookie logins, WiFi password viewing, "anti-forensics"
  and "EDR evasion".
- **Language / deps:** Windows batch menus, Python (`requests`, `colorama`),
  `cybeross.rar` (367 MB).
- **Concerns:** credential theft, malware building, phishing, evasion; several
  entries are placeholders that call non-existent scripts, and the "premium"
  unlock is a hardcoded string, i.e. fake functionality.
- **`Cybersecurity-tools/programs/img` (the actual payload):** ~120 Python
  scripts and a set of subfolders (`stealer/`, `grabber/`, `keylogger/`,
  `rat_builder/`, `ransomwarebuild/`, `virus/`, `telegram/`, `wifi/`,
  `FileDetectedByAntivirus/`, `win-x64/`) plus two installers. It mixes four
  groups: (a) genuinely offensive tooling — Discord token/webhook tools, RAT and
  virus builders, stealers, keyloggers, phishing pages, DoS scripts, ARP
  spoofing, hash/zip cracking, doxing and people-tracking, fake payment screens,
  proxy scraping; (b) OSINT-lite utilities — IP/e-mail/phone lookup, website
  info scan, EXIF dump, card/IBAN checks; (c) Discord automation/abuse; (d)
  placeholders and third-party binaries.
- **`Cybersecurity-menu-v2`:** batch menus (`L@CK0UT.bat`,
  `L@CK0UT-BOTNET.bat`, `multitool*.bat`), an Ollama installer, and
  `Program/`, `Tools/`, `Scripts/`, `Exploits/`, `Payloads/`, `Premium/`
  directories used by the menu.
- **Rebuilt natively (45 modules total):** system information, network and IP
  inventory, DNS, scoped port inventory, HTTP header/TLS/fingerprint audits,
  site audit (robots/sitemap/security.txt), file and log analysis, EXIF parsing,
  identifier validation (card/IBAN/IMEI), local secret scanning, hashing/HMAC/
  encoding, JWT inspection, TOTP verification, address/e-mail/phone intelligence
  and reporting. From the menu's host side: service and autorun inventory,
  security posture (patch level, Defender, firewall, UAC, RDP, SMB1), event-log
  triage, scope-guarded ICMP route trace, local account audit and lockout policy,
  scheduled-task XML triage, a twelve-control read-only hardening advisor,
  Authenticode signature inspection, USB storage history, local listener
  inventory, a read-only adapter/route configuration snapshot, FTP/SSH/SMB
  banners, bounded CIDR host discovery, multi-target reachability, same-origin
  links, fixed-list content discovery, conservative vulnerability indicators, a
  composite site report, an IoC file scanner and pcap/pcapng packet analysis.
- **Status: partial by design.** The 45 delivered modules are read-only analysis,
  scoped diagnostics and passive packet evidence. Flood/load generators, the
  botnet controller/agent, identity dossier, OathNet API clients, stealers,
  token grabbers, RAT/virus builders, ransomware, keyloggers, phishing, dumpers,
  cracking and evasion are excluded permanently; several original menu entries
  were non-functional placeholders and the premium unlock was a hardcoded string.

## 6. `discord-SHIT` (`Disserv`, `PySilon-malware-3.7.5`)

- **What:** Discord-controlled malware (PySilon lineage).
- **Status: excluded.** Malware; not inspected beyond identification, not run.

## 7. `DiscordRAT-2.1` (+ zip, `discord-rat.py`, `discord-rat-*.bat`)

- **What:** Python RAT with Discord bot C2: `!shell`, `!screenshot`, `!keylogger`,
  `!webcampic`, `!clipboard`, `!geolocate`, `!uacbypass`, `!download/!upload`,
  browser-history theft, self-deletion. Contains a hardcoded bot token.
- **Language / deps:** Python (`discord.py`, `pyautogui`, `pynput`, `cv2`, `PIL`).
- **Status: excluded.** Remote access trojan, keylogging, surveillance,
  credential/token material. Nothing reimplemented.

## 8. `files/Ddos`

- **What:** `advanced_syn_flood.py`, `distributed_syn_flood-Bots.py`, `info.bat`.
- **Status: excluded.** Raw packet flooding against third parties.

## 9. `IPTOOLKIT-main`

- **What:** `.bat` wrapper plus a `files/` directory; README: "just sum simple
  network stuff" — IP lookups and network information.
- **Language / deps:** Windows batch, external network services.
- **Status: integrated (native).** Reimplemented without any third-party lookup
  service: `network.interfaces`, `network.dns`, `network.connectivity`,
  `network.port_scan` (scoped), plus the dashboard's outbound-IP detection.

## 10. `lcqt2`, `lcqt2-2.5.0` (+ zip), `windows-portable.zip`

- **What:** Lunar Client Qt 2 — a Minecraft client injector/patcher (Kotlin agent
  + Rust injector + Gradle) that unlocks paid cosmetics, allows cracked accounts
  and enables disabled server mods (X-ray/"staff" mods, free-look, no-hit-delay).
- **Language / deps:** Kotlin/Java (agent), Rust (injector), Gradle, JVM 17.
- **Concerns:** process injection into a game client, licence/ToS circumvention,
  cracked-account support.
- **Status: excluded.** Game-client injection and account/ToS circumvention are
  not defensive functionality and are not reimplemented.

## 11. `malware-isolated`

- **What:** isolated copy of DiscordRAT.
- **Status: excluded.** See §7. Kept untouched; do not execute it.

## 12. `sessionsploit-main` (+ zip)

- **What:** C# GUI around SharpRDPHijack: RDP session hijacking; ships
  `sessionsploit.exe`.
- **Language / deps:** C#/.NET, prebuilt Windows executable.
- **Status: excluded.** Session hijacking/impersonation of other users.

## 13. `spammer`, `spammer.py`, `spamer.py`, `SpamerSMS.bat`, `gui*.bat`

- **What:** OTP/SMS bombing automation. `spamer.py` posts registration/OTP
  requests to many real vendors (BTN/Jenius, Ruparupa, Mapclub, OYO, Depop,
  Sooplai, Sociolla, OLX, Matahari, Klikindomaret, QTVA, ...) with embedded
  keys/cookies. `spamerSMS.bat` copies itself into Windows Startup and calls
  `shutdown -f`; `gui-number-*.bat` are wrappers.
- **Language / deps:** Python `requests`, Windows batch, `curl`.
- **Concerns:** harassment/abuse of third-party services and their customers,
  hardcoded credentials, persistence and destructive commands.
- **Status: excluded.** No OTP/SMS sending, no scheduling, no persistence and no
  destruction is implemented. The platform's reporting module only writes local
  files.

## 14. `tiktok_views.py`

- **What:** loops against a third-party engagement panel to inflate TikTok
  views/followers/likes/shares.
- **Status: excluded.** Platform-manipulation/engagement fraud.

## 15. `UserFinder-main`

- **What:** Bash script (Sherlock-like) that probes public sites for a username.
- **Language / deps:** Bash, `curl`, `jq`, third-party API.
- **Status: excluded (by design).** Username enumeration is dual-use: it is most
  often used to locate and profile a person. The platform does not include
  people-search functionality.

## 16. `UserFinder`-adjacent and root batch files

`Bot - run.bat`, `discord-rat-server.bat`, `discord-rat-client.bat`,
`psexec.bat`, `‏‏discord-rat-client.bat`, `lolDONT-RUN*.bat`, `gui-number-*.bat`:
launchers and warnings for the tools above. **Not executed, not ported.**

## 17. Netcat 1.11 for NT sources

- **Files:** `netcat.c`, `doexec.c`, `getopt.c`, `getopt.h`, `Makefile`,
  `readme.txt`, `hobbit.txt` (1998, Weld Pond / *hobbit*).
- **What:** TCP/UDP client-server, DNS forward/reverse lookup, port probing,
  hex dump, telnet responder, `-e` command execution.
- **Status: partial (integration of the diagnostic core).** Reimplemented
  natively: TCP connect probing with latency and banner capture
  (`net/scan.rs`), native DNS queries (`net/dns.rs`), a minimal HTTP/1.1 client
  (`net/http.rs`) and interface/traffic inventory. The remote-shell (`-e`),
  listener and file-transfer modes are excluded (they exist to give shell access).
  The C sources are untouched and were not compiled.

## 18. `payload.py`

- **What:** collects hostname, IP, FQDN, OS, architecture, CPU, memory, disk and
  network details, then POSTs them to a Discord webhook; contains a partially
  commented-out Flask screen streamer.
- **Status: partial.** The local inventory idea became `system.info` (displayed
  locally only). Webhook exfiltration and screen streaming are excluded.

## 19. `PAYLOADS_SUMMARY.md`, `hobbit.txt`, `received.txt`, media

Prior analysis notes, historical Netcat notes, a received text file, two `.mov`
files, `resized_1024x512.png`, `Wireshark.lnk`, `license.txt`. Reference only;
none is loaded by the application.

---

## Dependency summary observed in the collection

| runtime | where | used by the new platform? |
|---------|-------|---------------------------|
| Python 3 | most tools | **no** |
| C#/.NET | sessionsploit | no |
| Kotlin/Java + Gradle | lcqt2 | no |
| C (1998) | netcat | no (reimplemented in Rust) |
| Windows batch | menus/launchers | no |

## Coverage of the module categories requested

| requested | delivered |
|-----------|-----------|
| System information | `system.info`, `system.processes` |
| Security configuration audit | `system.audit` |
| Network interfaces / connectivity / traffic | `network.interfaces`, `network.connectivity` |
| DNS diagnostics | `network.dns` |
| Port & service inventory | `network.port_scan` |
| Authorized asset discovery | `network.port_scan` under explicit scope |
| HTTP security configuration | `web.headers` |
| TLS certificate analysis | `web.tls` |
| File analysis, hashes, integrity | `analysis.file` |
| Log analysis | `analysis.logs` |
| Hashing / encoding / crypto utilities | `crypto.toolkit` |
| Real-time monitoring | `monitoring.sample` + dashboard sampler |
| Reporting, JSON/CSV export, history | `reporting.export`, Operations Console |
| DDoS / DoS | **not delivered** (excluded, see report) |
| RATs, stealers, spam, phishing, cheats | **not delivered** (excluded) |

---

## Inventory update — 2026-12-02 (upgrade audit)

Re-checked against the live tree, not remembered:

| measure | value | how it was counted |
|---|---|---|
| top-level entries in `Payloads/` | 18 | `Get-ChildItem` |
| first-party `.py` files in the collection | 372 | recursive listing excluding vendored trees |
| vendored `.py` files (site-packages, venvs) | 9,991 | recursive listing of the vendored trees |
| `byob-master` | populated (32 first-party `.py` + a venv), not empty | recursive listing |
| credential-bearing files (`passwords.txt`, `token.txt`) | present | **presence only — contents never opened** |

### The two files named in the upgrade brief

| supplied file | located at | size |
|---|---|---|
| CybeRoss python launcher | `Cybersecurity-tools/Cybersecurity-tools/programs/img/cybeross_launcher.py` | 35,658 B / 758 lines |
| roy's Multi Tool | `Cybersecurity-tools/Cybersecurity-tools/programs/img/multitool.bat` | 26,881 B / 1,047 lines |

Per-entry treatment is in `docs/SOURCE_MIGRATION_MATRIX.md`. Summary: 9 rows
are already served natively, 5 partially, 22 are scheduled, 9 are excluded and
0 are missing. The two largest lawful ideas taken from them are categorised
capability panels (CybeRoss) and a Windows auditing workbench (Multi Tool);
everything destructive, credential-related or people-targeted is refused.

### Laws that applied to this audit

- read-only inspection of the reference tree; nothing was executed there;
- no reference code, asset or string was copied into `LULZ/`;
- files that may contain credentials were noted by name only;
- the new platform never invokes `cmd`, PowerShell, `python`, `nmap`, `curl` or
  `tshark`, so no reference capability can be reached through a subprocess;
- the counts above are what this session actually measured, not estimates — the
  collection has changed since the first pass (qa-automation was absent then,
  present now), which is why the totals differ from earlier notes.