# USER GUIDE

## Startup

The window opens on the boot screen: the animated mask, the project name and a
line for each check that actually ran (config path, module count, async worker
count, host, CPU, memory, log bus, storage). Lines marked `[warn]` or `[fail]`
reflect real results. Press Enter, click, or wait for the sequence to finish and
the session opens automatically.

## Layout

- **Top bar** — project mark on the left, the active area label and the active
  interface-mode chip, then probe status, running/completed job counts and the
  local clock on the right. **Skid UI** uses one flat surface and no motion;
  **LulzSec** uses the dense console with a local GIF signal and silent reel.
- **Workspace rail** — all fourteen areas, with the active row highlighted in the
  single signal colour. Above it: the small animated mask, session id, scope
  (authorized targets, loopback policy), registered module count and job counts.
  Below it: identity-texture status and the version.
- **Status bar** — a short confirmation or error, otherwise a one-line hint.

## Workspace areas

- **Dashboard** — operations, host, network posture, storage and identity carrier.
- **Lab Manager** — current session, planned targets, objectives, stored sessions
  and database counts. A planned target is intent, not authorization.
- **Reconnaissance** — DNS diagnostics, address, e-mail and telephone intelligence.
- **Enumeration** — interface inventory, connectivity, port inventory, technology
  fingerprint and route trace.
- **Vulnerability Assessment** — recorded high/warn findings, plus the assessment
  modules that produced them. It never runs an exploit.
- **Web Security / Windows Audit / Local Analysis** — catalogues limited to the
  matching module families, each row handing off to the real form.
- **Module Explorer / Operations Console** — unchanged forms, live results and
  lifecycle log.
- **Evidence Manager** — seal a finished operation to a JSON snapshot, verify its
  SHA-256, copy the path and read the custody ledger.
- **Learning Center** — fourteen area guides: authorization, operations,
  evidence and reports, lab practice, reading the interface.
- **Reports** — JSON, CSV or HTML from the current session, written to the export
  directory. An empty report is refused.
- **Settings** — scope, appearance, identity, logging, concurrency and the
  in-memory history budget.

## Overview (dashboard)

- **Operations header** — session clock, host uptime, live CPU with a sparkline,
  memory with a bar, process count.
- **Identity carrier** (right column, top) — the ASCII mask following the base
  texture, with the procedural field as fallback.
- **System overview / Network posture / Storage** — live values sampled from the
  OS every 500 ms; the probe runs every 20 s over TCP and reports RTT and DNS
  timing, or a failure reason. Storage shows free/total per mount.
- **Active operations** — running jobs with progress and a `cancel` button.
- **Recent operations** — completed jobs; click a row to open the console.
- **Security signals** — warnings and high findings from completed jobs.
- **Quick launch** — one click to queue a module that needs no parameters.

## Module explorer

1. Filter by text (name, id or summary) and by category.
2. Select a module to see its description and configuration form.
3. Fill the form; numeric fields are validated before submission.
4. `run module` queues the job and returns immediately — the UI stays responsive.
5. The **output viewer** shows the latest run for that module: status, duration,
   parameters, notes, findings colored by severity (INFO/PASS/WARN/HIGH) and the
   structured JSON result.
6. To keep a configuration, type a **preset name** below the form and press
   `save preset`. The six newest presets for that module appear above the form;
   click one to fill its parameters, or `x` to delete it. Up to 25 are retained
   per module. Secret/token/password/key fields are omitted from the saved preset
   and cleared when it is applied, so credentials must be re-entered.
7. When the latest run still has its raw parameters (a run from this process),
   the output viewer shows `repeat`. It queues the same module with the same
   values; scope checks run again. Restored historical runs hide it.
8. Presets are inputs only. Saving one does not queue a job or widen scope.

### Practical notes per module

- `network.port_scan` only accepts loopback (if enabled) or targets listed in
  Settings → Network scope. Wildcards (`*.lab.internal`) and IPv4 CIDR ranges are
  supported. Ports accept `22,80,443,8000-8010` and are capped by the port budget.
- `network.dns` needs an IP for PTR lookups; leave the resolver empty to use the
 system resolver read from `/etc/resolv.conf` where available, or a documented
 fallback. A manually supplied resolver must also be in Network scope. UDP
 advertises EDNS(0); choose **Transport: DoT** (TLS on port 853) or **DoH**
 (authenticated `POST /dns-query` on port 443) to encrypt the query. Both
 encrypted transports validate the resolver certificate and IP SAN; plain UDP
 is unencrypted.
- `web.headers` sends one GET; it does not follow redirects or send credentials.
- `analysis.file` and `analysis.logs` take a path; hashing streams in 64 KiB
  chunks so large files do not load into memory.
- `crypto.toolkit` takes text in the input box or a file path when the input is
  empty; `hmac-sha256` requires a key.
- `monitoring.sample` reports min/avg/max over the window; cancel it at any time.
- `reporting.export` writes `lulz-report-<timestamp>.json|csv` to the reports
  directory and reports the exact path and size.
- `recon.ip` classifies an address locally (loopback, RFC 1918, CGNAT, TEST-NET,
  multicast, reserved, unique-local, link-local) and can resolve its PTR.
- `recon.email` validates syntax, then resolves MX, SPF (`v=spf1`, including
  `-all`/`~all`) and DMARC (`_dmarc`), and flags disposable or role mailboxes and
  the mail provider. No SMTP probing, no message sent.
- `recon.phone` normalises to E.164, checks the national length for the dialling
  code, prints a national form and a prefix-based line type. Numbers without a
  country code use the `region` field (default `US`).
- `web.fingerprint` and `web.site_audit` contact a host, so the host must be in
  the authorized scope. `site_audit` reads robots.txt, sitemap.xml,
  `/.well-known/security.txt` and the landing page (bounded, no recursion).
- `analysis.exif` reads JPEG `APP1`, bare TIFF, PNG `eXIf`, WebP `EXIF` and
 HEIF/HEIC Exif, and extracts printable vendor maker-note strings. GPS
 coordinates are reported as HIGH severity because they identify where a photo
 was taken.
- `analysis.identifiers` checks a card (Luhn + scheme), an IBAN (mod-97 + country
  length) or an IMEI (15-digit check). Shape only: it proves nothing about an
  account existing.
- `analysis.secret_scan` walks a file or directory (max 200 files, 4 levels) and
  reports credential patterns with only four leading characters kept.
- `crypto.jwt` decodes header/payload, flags `alg: none`, checks `exp`/`nbf`/`iat`,
  verifies HS256/384/512 with a secret and RS/PS/ES with a PEM or DER public key. `crypto.totp` computes or verifies
  an RFC 6238 code (SHA-1/256/512) from a base32 secret or a pasted `otpauth://` URI;
  the URI supplies issuer, algorithm, digits and period. Verification accepts ±1 step.
- `network.listeners` reads the Windows owned-PID TCP listener and UDP
  endpoint tables for IPv4 and IPv6. It reports the local address, port, PID and
  process name; it never contacts a remote host. `include_udp` controls UDP rows.
- `system.netconfig` snapshots adapter configuration and the IPv4/IPv6 route
table through `iphlpapi`: adapter index, name, description, MAC, MTU, type,
operational status, DHCP/IPv4/IPv6 flags, unicast addresses with prefixes, DNS
suffix and DNS servers, plus destination prefix, next hop, interface, metric and
protocol for each route. It is read-only and visibly sanitises bidi/control marks
in adapter text. `include_routes=false` limits it to adapters; `max` caps rows.
- `system.accounts` enumerates local users, resolves their groups and identifies
  Administrators, Remote Desktop Users and Backup Operators by group SID. It
  reports enabled state, lockout, password-required/expiry flags, password age and
  never reads password material.
- `system.usb_history` reads `USBSTOR` to list mass-storage devices the host has
  enumerated, including detached devices. It parses vendor, product, revision,
  serial and friendly name. A record does not mean the device is attached now.
- `system.services` enumerates configured services (start type, image path) and
  autoruns from the Run keys and both Startup folders. It flags automatic services
  whose binary sits in a user-writable directory, unquoted paths containing spaces,
  and Run entries whose target no longer exists. Microsoft services are hidden
  unless `include_microsoft` is enabled.
- `system.posture` reads the OS build and UBR, the three firewall profiles,
  Defender (policy and real-time), UAC, RDP, SMB1, WDigest and LSA protection. It
  reports values and changes nothing.
- `system.events` summarises error/critical events from System, Application and
  Security over a chosen window, grouped by provider and event ID. The Security
  channel needs an elevated process; without it the run still succeeds and says so.
- `network.route` walks up to 30 hops with two TTL-limited ICMP echoes per hop and
  800 ms timeouts. The destination must be in the authorized scope; non-answering
  hops show as `* * *`.
- `analysis.ioc` scans a directory read-only for launcher-shaped files (double
  extensions, PE binaries in temp/AppData/Downloads/Startup) and common malware
  command patterns, and reports a SHA-256 for each hit. A match is a reason to look,
  not a verdict.
- `network.pcap` reads a `.pcap` or `.pcapng` file (`source=file`) or captures
  live IPv4 traffic (`source=live`, Windows and Administrator). It reports
  protocol mix, top talkers, conversations, destination ports, DNS names, TLS
  SNI/versions, cleartext HTTP, ARP and traffic indicators such as possible port
  scans or SYN-heavy traffic. Live capture uses the raw `SIO_RCVALL` socket.

## Operations console

- Timestamped, level-colored entries (`TRACE/DEBUG/INFO/WARN/ERROR`), filterable
  by level and text, following the tail when `follow` is on.
- `copy view` copies exactly the visible entries to the clipboard.
- `clear log` empties the history (capacity is bounded by settings).
- The right column lists jobs with `x` to cancel and `cancel all` /
  `clear finished` actions.
### Stored history

- The **stored history** card above the task list opens the 50 newest persisted
  sessions. Choose a session, then an operation, to read its findings from the
  database. The current session is selected by default.
- `set baseline` marks the open operation. Select a different operation to see
  `+ added`, `- removed` and `~ changed` findings above its own findings;
  `clear baseline` ends the comparison.
- Browsing is read-only: it does not re-run a module, restore jobs into the live
  list, or change scope.

## Settings

- **Visual identity** — accent hex (validated), scanlines, CRT noise, glitch,
  reduced motion, animation FPS cap. Changes apply after `save configuration`.
- **Identity carrier** — status of the base texture, the file in use, a toggle to
  draw it behind the glyphs, an image path field, and `reload texture`. Without a
  usable image the procedural field is drawn.
- **Performance and jobs** — concurrent jobs (1–8), connect timeout (100–30000 ms),
  port budget (1–4096), scan concurrency (1–256), history budget (25–2000),
  session id and database path.
- **Network scope** — one target per line: exact host, `*.domain`, or IPv4 CIDR;
  loopback toggle; optional DNS resolver.
- **Interface mode** — choose **Skid UI** for a simple, large-type shell with no motion,
  or **LulzSec** for the dense operator console with the animated signal and silent
  local reel. Both modes expose all fourteen areas and the same capabilities.
- **Logging and export** — level, retention, export directory
  (default shown below the field).
- `save configuration` validates, clamps, writes JSON and applies the new values;
  `reload from disk` re-reads the file; `reset draft to defaults` only changes
  the form until saved.

## Rendering check

`LULZ --capture DIR` renders all fifteen screens at 1080×680 and 1360×860 in
both UI modes through egui's own screenshot path, writes `01-…` to `60-…` PNG
files and exits. It is how the layout in this guide was verified; it opens a real
window briefly.

## Reduced motion and performance

With `reduced motion` enabled the mask stops animating: no scanline motion, no
noise, no glitch, and widget animation time is zero. The animation also pauses
when the window is unfocused or minimised, and repaints drop to 750 ms.

## Scope discipline

Only inventory targets you own or have written permission to test. `system.audit`
touches loopback only; every outbound operation refuses targets outside the scope
list, including port scans, HTTP/TLS inspection and route traces. There is no
load generator, flood, botnet, people-search or breach-lookup capability in the
build. Nothing in this application installs software, establishes persistence or
exfiltrates data. Local sessions, schedules and evidence are stored only in the
data directory the operator chooses.

## Troubleshooting

| symptom | meaning |
|---------|---------|
| `scope violation` | add the target in Settings → Network scope |
| `no response from <resolver>` | UDP 53 blocked; set an explicit resolver or choose DoT/DoH if the encrypted port is reachable |
| `DoT handshake with <resolver> failed` | port 853 blocked or the resolver certificate is not valid for its IP; try another resolver or UDP |
| `DoH handshake with <resolver> failed` / `DoH connect ... failed` | port 443 blocked or the resolver certificate is not valid for its IP; try another resolver or transport |
| `handshake failed` | TLS inspection could not negotiate; check host/port |
| `hmac-sha256 requires a key` | fill the key field |
| `run an operation first — an empty report is not written` | the report needs at least one current operation |
| `config could not be parsed` | the JSON was edited; defaults are loaded and the note is shown |