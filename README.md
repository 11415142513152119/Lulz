# LULZ? — native cybersecurity workstation

LULZ? is a native Rust desktop application for **authorized** security work and
HTB/VirtualBox lab practice. It provides scoped reconnaissance, host and Windows
auditing, web-configuration inspection, local forensics, evidence custody and
HTML/JSON/CSV/PDF reporting in one executable. It does not ship a Python runtime,
a shell wrapper or an installer service. Everything it runs is Rust, and every
remote request must pass the operator's explicit scope list first.

> Use LULZ? only on systems you own or have written permission to test. The
> scope guard is a safety rail, not a substitute for authorization.

## Interface modes

Both modes expose the same fourteen workspace areas and all 45 modules. Only
density and presentation change; the simple shell hides nothing.

| mode | name in Settings | character |
|---|---|---|
| simple | **Skid UI** | large type, one clear path, pinned actions, zero animation |
| advanced | **LulzSec** | dense operator console, signal rail, embedded local anon GIF and silent MJPEG reel |

Open **Settings → Interface mode** to switch at runtime. The choice is persisted,
and the sidebar plus all screens redraw immediately. The media assets are
embedded in the executable: nothing is fetched from the network, no audio is
played, and Skid UI does not animate.

## Capabilities

| area | modules |
|---|---|
| Host / Windows audit | `system.info`, `system.processes`, `system.audit`, `system.services`, `system.posture`, `system.events`, `system.tasks`, `system.hardening`, `system.accounts`, `system.lockout`, `system.usb_history`, `system.netconfig`, `system.signature` |
| Network | `network.interfaces`, `network.connectivity`, `network.dns`, `network.port_scan`, `network.route`, `network.hosts`, `network.sweep`, `network.banners`, `network.listeners`, `network.pcap` |
| Web configuration | `web.headers`, `web.tls`, `web.fingerprint`, `web.site_audit`, `web.links`, `web.discovery`, `web.indicators`, `web.site_report` |
| Local forensics | `analysis.file`, `analysis.logs`, `analysis.exif`, `analysis.identifiers`, `analysis.secret_scan`, `analysis.ioc` |
| Crypto | `crypto.toolkit`, `crypto.jwt`, `crypto.totp` |
| Recon | `recon.ip`, `recon.email`, `recon.phone` |
| Telemetry / reports | `monitoring.sample`, `reporting.export` |

`network.route`, `network.listeners`, `system.hardening`, `system.accounts`,
`system.lockout`, `system.usb_history`, `system.netconfig` and `system.signature`
are Windows-only; the remaining modules are portable.

Highlights:

- bounded, scope-checked TCP port inventory and CIDR host discovery;
- DNS over UDP, DoT and authenticated DoH, with certificate and IP-SAN checks;
- web header/TLS/fingerprint inspection and a conservative site report;
- read-only Windows patch, Defender, firewall, UAC, RDP, SMB1 and audit posture;
- scheduled-task XML triage, service/autorun inventory and USB storage history;
- pcap/pcapng analysis with optional live Windows capture;
- SHA-256 evidence sealing, custody ledger and four report formats;
- persistent SQLite sessions, presets, schedules and operation history.

## Safety boundary

Permanently excluded, in the code and in the product behaviour: malware, RATs,
C2, remote shells, credential theft, phishing, token theft, brute force,
credential stuffing, DoS/DDoS, account takeover, persistence, evasion,
destructive attacks, automated exploitation, doxxing, people search, Wi-Fi
password extraction and scope bypass. There are no flood or botnet modules and
no breach/stealer lookup integration.

Outbound modules require a target that matches the Settings scope list. Wildcards
and IPv4 CIDRs are supported, loopback is opt-in, and packet capture is passive.
Modules never write to a target. Evidence and configuration stay in the local data
directory; there is no telemetry or hidden update channel.

## Build

Requirements: Windows 10/11, Rust 1.80 or newer and the MSVC C++ build tools.

```powershell
cargo build --release --offline --bin LULZ
.\target\release\LULZ.exe --portable
```

`--portable` keeps config, sessions, evidence and reports beside the executable
under `LULZ-data\`. Without it, state lives in `%APPDATA%\LULZ`. An explicit
`LULZ_DATA_DIR` overrides both. Run `LULZ.exe --help` for the CLI.

## Verification

```powershell
cargo fmt --check
cargo test --offline --bin LULZ
cargo clippy --all-targets --offline -- -D warnings
cargo build --release --offline --bin LULZ
.\target\release\LULZ.exe --self-test
.\target\release\LULZ.exe --self-test --online
.\target\release\LULZ.exe --capture target\capture-final
```

The offline suite currently has **188 passing tests, 0 failed, 1 ignored**; the
offline self-test drives **29 jobs** (36 with `--online`) and prints `result: pass`.
The capture harness renders all **15 screens at two sizes in both UI modes**
(60 PNG frames) under the chosen output directory.

## Documentation

- [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) — screens, module forms and operation workflow
- [`docs/CURRENT_STATE.md`](docs/CURRENT_STATE.md) — verified state and acceptance evidence
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — layering, engine, network and storage design
- [`docs/IMPLEMENTATION_ROADMAP.md`](docs/IMPLEMENTATION_ROADMAP.md) — phase status and remaining gaps
- [`docs/PROJECT_INVENTORY.md`](docs/PROJECT_INVENTORY.md) — source collection inventory
- [`docs/SOURCE_MIGRATION_MATRIX.md`](docs/SOURCE_MIGRATION_MATRIX.md) — feature-by-feature migration record
- [`docs/INTEGRATION_REPORT.md`](docs/INTEGRATION_REPORT.md) — what was integrated and what was refused
- [`docs/RELEASE.md`](docs/RELEASE.md) — packaging and signing
- [`SECURITY.md`](SECURITY.md) — safety model and vulnerability reporting

## License

MIT. See [`LICENSE`](LICENSE).
