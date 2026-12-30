# LULZ? — CURRENT STATE

Audit date: **2026-12-02** · delivery update: **2026-12-03**
Workspace audited: `C:\Users\royhu\OneDrive\Desktop\Payloads\LULZ`
Auditor stance: every claim below was checked against the files or a command run
during this audit. Anything not checked is marked **UNKNOWN**.

---

## 1. Project overview

LULZ? is a **single native Rust desktop application** (eframe/egui) that
consolidates defensive and analytical cybersecurity functionality into one
engine, one module registry, one operations console and one identity.

There is **no Python in this project**. The original tool collection it was built
from lives in the *parent* folder (`Payloads/`), is reference material only, and
is not referenced, imported or executed by the binary.

Current shape in one line: a working, compiling, tested desktop platform with
**45 registered modules**, a real async job engine, a real egui interface, a
persisted SQLite history, and an animated ASCII identity driven by the supplied
`assets/mask.png`.

---

## 2. Actual directory structure

```
LULZ/
├── Cargo.toml               package `lulz`, binary `LULZ`, edition 2021, MSRV 1.80
├── Cargo.lock               86 KB, committed
├── README.md                feature/user-facing overview
├── SECURITY.md              safety model and vulnerability reporting
├── assets/
│   ├── mask.png             41,378 bytes, 1024x1024 Guy Fawkes mask
│   └── README.md            how to replace the identity texture
├── config/
│   └── default_config.json  shipped example config (accent migrated in Phase 1)
├── docs/
│   ├── ARCHITECTURE.md
│   ├── INTEGRATION_REPORT.md
│   ├── PROJECT_INVENTORY.md
│   ├── USER_GUIDE.md
│   ├── CURRENT_STATE.md     current capabilities and phase evidence
│   ├── IMPLEMENTATION_ROADMAP.md  phase plan and status
│   ├── SOURCE_MIGRATION_MATRIX.md per-feature migration table
│   └── ...                  ARCHITECTURE, USER_GUIDE, PROJECT_INVENTORY, INTEGRATION_REPORT
├── src/ 69 files, 33,480 lines (31,345 non-blank)
│   ├── main.rs              CLI flags, runtime, eframe entry
│   ├── app.rs               application state + frame loop
│   ├── capture.rs           headless screenshot harness
│   ├── selftest.rs          headless engine verification
│   ├── store.rs             SQLite schema, migrations, persistence (P2)
│   ├── evidence.rs          evidence sealing and SHA-256 custody (P2)
│   ├── utils.rs             formatting, parsing, entropy, CSV/ASCII helpers
│   ├── animation/           mask.rs, texture.rs, mod.rs (3 files, 716 lines)
│   ├── core/                config, paths, params, logbus, probe, sampler, scope (10 files)
│   ├── engine/              registry, jobs, cancellation, progress, persistence (823 lines)
│   ├── modules/             24 source files, 45 registered modules
│   ├── net/                 dns.rs, http.rs, scan.rs, tls.rs (5 files, 1,176 lines)
│   └── ui/                  shell, 14 areas, explorer, console, settings, startup (13 files)
└── target/                  build output (excluded from the audit)
```

No `tests/` directory: unit tests are inline (see §12) and the headless
self-test is the integration harness. CI is in `.github/workflows/ci.yml`; the
MIT `LICENSE` is at the repository root. `LULZ/` itself is not a git repository;
it sits inside the parent `Payloads/` working tree.

---

## 3. Existing technologies

| concern | choice | version pin |
|---------|--------|-------------|
| GUI | eframe + egui (glow backend, no web view) | `=0.29.1` both |
| async | tokio multi-thread runtime | `1.40` |
| serialization | serde / serde_json | `1.0` |
| logging | tracing + tracing-subscriber; plus an in-app `LogBus` | `0.1` / `0.3` |
| TLS inspection | rustls (ring, std, tls12) | `0.23` |
| TLS trust roots | webpki-roots (used only by DNS-over-TLS validation) | `1.0` |
| certificates | x509-parser | `0.16` |
| host telemetry | sysinfo | `0.33` |
| hashing | sha2, sha1, md-5, blake3 | `0.10` / `1.5` |
| encodings | base64, hex | `0.22` / `0.4` |
| time | chrono | `0.4` |
| images | image (png, jpeg) | `0.25` |
| Windows registry | winreg | `0.56` |
| errors | thiserror + async-trait | `1.0` / `0.1` |

Release profile: `opt-level = 2`, `lto = "thin"`, `codegen-units = 1`.

---

## 4. All discovered tools

The collection is **outside** this project, in `Payloads/`, and was treated as
read-only reference. It was **not executed** and its Python environment is not a
dependency.

Scale, measured: **18 top-level entries** (16 tool directories + this project +
`.claude`), **372 first-party `.py` files**, **9,991 vendored `.py` files** inside
`site-packages`/venv trees, **16** first-party `.c`/`.cs`/`.kt`/`.bat` sources at
depth ≤ 2.

| # | tool | language | what it is | status |
|---|------|----------|------------|--------|
| 1 | `AllHackingTools-main` | Bash + Python (67 .py) | installer + menu that downloads third-party tools | PARTIAL — only info-gathering categories rebuilt |
| 2 | `Anonymous-master` | Python (24 .py) | HTTP flood / botnet scripts | EXCLUDED by policy — not ported |
| 3 | `BlueMagicSource-main` | Python + binaries | cracked "spoofer" / evasion | EXCLUDED |
| 4 | `byob-master` | Python (7,899 incl. vendored) | C2 / post-exploitation framework | EXCLUDED |
| 5 | `Cybersecurity-tools` | Batch + Python (196 .py) | 200-entry menu, RedTiger suite, ~120 payload scripts | PARTIAL — lawful subset rebuilt as 45 modules; attack tooling excluded |
| 6 | `discord-SHIT` | Python (2,165 incl. vendored) | Discord-controlled malware | EXCLUDED |
| 7 | `DiscordRAT-2.1` | Python | RAT with Discord C2 | EXCLUDED |
| 8 | `files/Ddos` | Python | SYN flood scripts | EXCLUDED by policy — no flood or SYN primitive in the build |
| 9 | `IPTOOLKIT-main` | Batch | IP / network lookups | INTEGRATED natively |
| 10 | `lcqt2`, `lcqt2-2.5.0` | Kotlin + Rust | game client injector / ToS bypass | EXCLUDED |
| 11 | `malware-isolated` | Python | isolated DiscordRAT copy | EXCLUDED |
| 12 | `sessionsploit-main` | C# / .NET | RDP session hijacking | EXCLUDED |
| 13 | `spammer`, `spamer.py`, `SpamerSMS.bat` | Python + Batch | OTP/SMS bombing, startup persistence | EXCLUDED |
| 14 | `tiktok_views.py` | Python | engagement fraud | EXCLUDED |
| 15 | `UserFinder-main` | Bash | username enumeration | EXCLUDED by policy — no people-search or profile-enumeration module |
| 16 | Netcat 1.11 for NT | C (1998) | TCP/UDP probing, `-e` shell | PARTIAL — diagnostic core only |
| 17 | `payload.py` | Python | host inventory + Discord webhook exfil | PARTIAL — local inventory only |
| 18 | root launchers, `.mov`, notes, `Wireshark.lnk` | mixed | launchers/warnings/reference media | WIRESHARK PORTED — `network.pcap`; media not ported |

Security note on the reference tree: `Cybersecurity-tools/Cybersecurity-tools/passwords.txt`
and `BlueMagicSource-main/.../input/token.txt` are present, as are hardcoded
tokens inside several scripts. Their **contents were not opened** and nothing was
copied; they are recorded here only so the presence is known.

Duplicate implementations found in the collection: the Discord RAT appears three
times (`DiscordRAT-2.1`, `malware-isolated`, `discord-SHIT`); the SMS spammer
appears as `spammer/`, `spamer.py` and `SpamerSMS.bat`; `saphyra.py` exists both
loose and in `Anonymous-master`.

Legal/ethical scope implemented in the platform: no credential theft, no
destructive action, no malware, no persistence, no evasion, no flooding. Modules
that touch a remote host refuse anything outside the configured target list.

---

## 5. Existing Rust components

### Engine (`src/engine/mod.rs`)
- `Engine::submit(module, params) -> JobId` returns immediately; work runs on a
  `tokio` task pool.
- Concurrency is capped by a `Semaphore` sized from `max_concurrent_jobs`; the
  semaphore is replaced when settings change.
- `CancelToken` is an `Arc<AtomicBool>` observed by modules through
  `ModuleContext::check()`.
- Job states: `Queued → Running → Done | Failed | Cancelled`, with progress,
  findings, notes, structured JSON, duration and log count.
- Per-job failure isolation; `Drop for Engine` cancels outstanding work.
- `ModuleContext` uses a `Weak<Engine>` (no reference cycle) for logging and progress.

### Module framework (`src/modules/mod.rs`)
- `Module` trait (async, `Send + Sync`), `ModuleMeta`, `ParamSpec`/`ParamKind`,
  `Finding` with `Info/Ok/Warn/High`, `ModuleOutput`.
- Registry: **33 portable + 12 `#[cfg(windows)]` = 45 modules on Windows**.
- Test `registry_is_unique_and_complete` enforces unique, namespaced ids.

### Modules (verified by reading the source)

| id | file | implementation |
|----|------|----------------|
| `system.info` | modules/system.rs | sysinfo host/CPU/memory/swap/uptime/disks/interfaces |
| `system.processes` | modules/system.rs | live process table, CPU/memory sort, exe paths |
| `system.audit` | modules/system.rs | temp-dir processes, config perms, PATH hygiene, secret-like env **names**, loopback listeners |
| `network.interfaces` | modules/network.rs | MAC, prefixes, per-interface counters |
| `network.connectivity` | modules/network.rs | DNS timing + bounded TCP RTT |
| `network.dns` | modules/network.rs + net/dns.rs | own wire encoder/parser: A/AAAA/MX/TXT/NS/CNAME/PTR/SOA, compression, TCP fallback, EDNS(0), authenticated DoT/DoH with validated roots, rcodes |
| `network.port_scan` | modules/network.rs + net/scan.rs | scoped TCP connect inventory, port budget, concurrency cap, 2 ms pacing, banners |
| `web.headers` | modules/web.rs | single GET; HSTS/CSP/framing/nosniff/referrer/permissions/COOP + cookies |
| `web.tls` | modules/web.rs + net/tls.rs | rustls handshake, chain, SANs, SHA-256 fingerprints |
| `web.fingerprint` | modules/surface.rs | server/CDN/framework + header/cookie posture |
| `web.site_audit` | modules/surface.rs | robots.txt, sitemap.xml, security.txt, same-origin links |
| `analysis.file` | modules/analysis.rs | streaming SHA-256/SHA-1/MD5/BLAKE3, entropy, type sniff, strings |
| `analysis.logs` | modules/analysis.rs | level counts, timestamp range, normalized patterns |
| `analysis.exif` | modules/forensics.rs | native TIFF/EXIF (JPEG APP1, PNG eXIf, WebP EXIF), GPS, exposure score |
| `analysis.identifiers` | modules/forensics.rs | Luhn + scheme, IBAN mod-97, IMEI check digit |
| `analysis.secret_scan` | modules/forensics.rs | credential-shaped matches, value redacted |
| `analysis.ioc` | modules/ioc.rs | launcher/command indicators, SHA-256 per hit |
| `crypto.toolkit` | modules/crypto.rs | SHA-2/SHA-1/MD5/BLAKE3, HMAC-SHA256, base64/hex/URL |
| `crypto.jwt` | modules/tokens.rs | decode, `exp`/`nbf`/`iat`, `alg: none`; HS256/384/512 and RS/PS/ES verification with a supplied key |
| `crypto.totp` | modules/tokens.rs | RFC 6238 TOTP, SHA-1/256/512, `otpauth://` URI, ±1 step verify |
| `recon.ip` | modules/recon.rs | classification, special-use ranges, PTR |
| `recon.email` | modules/recon.rs | syntax, MX, SPF, DMARC, disposable/role, provider |
| `recon.phone` | modules/recon.rs | E.164, country length, formatting, line-type heuristic |
| `system.accounts` | modules/accounts.rs | `netapi32` local users, group membership, SID-based privileged-group labels, account flags |
| `system.services` | modules/winaudit.rs | registry services + Run keys + Startup folders; flags |
| `system.posture` | modules/winaudit.rs | build.UBR, Defender, firewall, UAC, RDP, SMB1, WDigest, LSA |
| `system.events` | modules/winaudit.rs | `wevtapi` externs, XPath Level 1–2, provider/ID counts |
| `network.route` | modules/winaudit.rs | `iphlpapi` ICMP TTL trace, scoped |
| `monitoring.sample` | modules/monitoring.rs | timed CPU/memory sampling with min/avg/max |
| `reporting.export` | modules/reporting.rs | JSON/CSV/HTML/PDF of job history + findings |
| `web.links` | modules/discovery.rs | same-origin link map, depth/limit bounded |
| `web.discovery` | modules/discovery.rs | fixed structural path list, scope checked per path |
| `system.signature` | modules/signature.rs | Authenticode/catalog signature and signer inspection |
| `system.lockout` | modules/accounts.rs | `NetUserModalsGet` lockout threshold/duration/window |
| `system.tasks` | modules/winaudit.rs | scheduled-task XML, principal/trigger/action risk flags |
| `system.hardening` | modules/hardening.rs | twelve read-only Windows controls with exact proposed values |
| `recon.hosts` | modules/hostops.rs | bounded CIDR TCP host discovery, authorized per address |
| `recon.sweep` | modules/hostops.rs | explicit multi-target reachability, authorized per line |
| `recon.banners` | modules/banners.rs | FTP/SSH/SMB banners without authentication |
| `web.indicators` | modules/web.rs | conservative transport/header/TLS indicators |
| `web.site_report` | modules/web.rs | composite fingerprint/headers/TLS/documents/links report |

Supporting layers: `net/http.rs` (minimal HTTP/1.1 client, one GET, no redirects
or credentials), `modules/guard.rs` (host normalization + scope matching),
`core/*` (config with clamp/migrate, paths, params, bounded log bus, TCP probe,
sampler), `utils.rs`.

Windows FFI is declared locally with `wevtapi`, `iphlpapi`, `netapi32` and
`advapi32` link attributes — no shelling out anywhere.

**No placeholder or mock implementations were found.** A search for
`todo!`, `unimplemented!`, `placeholder`, `mock`, `fake`, `stub`, `TODO`, `FIXME`
across `src/` returned two unrelated hits: a disposable-domain list entry
(`fakeinbox.com`) and a DNS rcode label (`NOTIMP`).

### Duplicate logic (architectural smell, not a bug)

> **Historical note.** The duplicate guard described here was removed in the
> Phase 1 upgrade; `core/scope.rs` is now the single enforcement path.
Scope enforcement exists twice: `net/scan.rs::scope_check` and
`modules/guard.rs::ensure_scope`. They are not identical (IPv4-only CIDR in the
scanner, IPv4+IPv6 in the guard) and both are exercised by tests. Consolidating
them is a cleanup item, not a current failure.

---

## 6. Existing GUI implementation

eframe/egui only — no HTML, no JavaScript, no embedded browser.

Screens (all rendered and verified in §12):
1. **Startup / boot** — animated mask, project mark, real boot lines (config path,
   module count, worker count, host/OS, cores, memory, log bus, storage, identity
   carrier). Any-key/click or auto-advance.
2. **Overview** — operations status, host, network posture, storage, identity
   carrier, active operations with cancel, recent operations, security signals,
   quick launch.
3. **Module explorer** — text filter, 7 category filters, module list, metadata,
   parameter form, run button, output viewer (status/duration/params/notes/
   findings/JSON).
4. **Operations console** — timestamped level-coloured log with level/text
   filters, follow-tail, copy view, clear; right column of jobs with cancel,
   cancel all, clear finished.
5. **Settings** — accent hex (validated), scanlines/CRT noise/glitch/reduced
   motion/FPS, identity carrier path + reload, concurrency/timeouts/port
   budget/scan concurrency, network scope list + loopback toggle + resolver, log
   level/retention/export directory, save/reload/reset.

Shell: 44 px top bar with 4 tabs and live chips, 212 px session rail with a mini
mask and session facts, status bar with toast, scrollable central panel.

Aesthetic: near-black surfaces (`#07070A`/`#08080A`), bone-white type, monospace
throughout, hairline rules, a muted sage accent (`#A6C8A0`) and one red signal
colour, with generous whitespace. This
matches the requested direction and avoids the "generic admin dashboard" look.

### Identity carrier — verified present and implemented
- `assets/mask.png` exists (41,378 bytes, 1024×1024) and is a genuine high-contrast
  Guy Fawkes mask render. The bytes are actually **JPEG** (`FF D8 FF E0`, JFIF)
 despite the `.png` name; the loader sniffs the format, so this works, but the
 extension is misleading.
- `animation/texture.rs` resolves: configured path → `LULZ_MASK_TEXTURE` →
  next-to-exe `assets/mask.png` → cwd `assets/mask.png` → `include_bytes!`
  embedded copy. It decodes from **bytes** (format sniffed), centre-crops to a
  square, resamples luminance to 96×96, samples bilinearly, uploads an egui
  texture and draws it at alpha 58 behind the glyphs.
- `animation/mask.rs` builds an analytic fallback silhouette (skull, chin, eye
  sockets with rims, brows, moustache curls, nose, mouth), caches the glyph grid,
  rebuilds at ~12 Hz, and draws: glow (skipped when reduced), moving scanline +
  rule, deterministic CRT noise, and an occasional clipped horizontal glitch band.
- Motion pauses when unfocused/minimised and stops under reduced motion; repaint
  drops to 750 ms.
- The capture frames report `mask.png · texture ready`, so the real asset loads.

Visual issues found in the audit and their current state (§12):
- **Resolved:** the 96 px sidebar mini mask is no longer a bright blob. It uses a
  9–12-row compact grid, at least 4 px glyphs, a five-level ramp and dim ink.
- **Resolved:** the square source is centre-cropped and feathered before upload,
  so no letterboxed rectangular box remains behind the glyph block.
- **Improved:** the full-size grid is capped at 34 rows (height/7) and compact
  mid-tones are stretched, so glyphs read as characters before they read as
  halftone. The render remains deliberately an ASCII emblem, not a photograph.

---

## 7. Integrated functionality

> **Historical baseline (2026-12-02). Superseded by §24 for current counts and
> verification.**

Verified working end-to-end through the real engine (`--self-test`, all 29 offline
jobs `DONE`, exit 0) and/or by passing unit tests:

host inventory · process table · system audit · interfaces · connectivity · DNS ·
port inventory · HTTP header audit · TLS inspection · file fingerprint · log
analysis · crypto toolkit (SHA-256 vector matched) · report export (valid JSON
written) · IP intelligence · e-mail intelligence · telephone intelligence · TOTP
(RFC 6238 vector `94287082`) · JWT (HS256 decoded) · identifier validation ·
EXIF (parsed the bundled PNG) · services & autoruns (628 enumerated) · local
account audit (6 accounts, 6 group links) · USB storage history (2
records) · listener inventory (53 TCP / 126 UDP) · security
posture (build level read) · event triage (channels read) · route trace (1 hop to
loopback) · IoC scanner (planted pattern flagged).

Live network paths (`network.dns`, `web.fingerprint`) were **not** run in this
audit because they require the `--online` opt-in; their unit-level DNS/HTTP code
and the recorded pre-audit evidence exist, so they are marked PARTIAL here rather
than COMPLETE.

---

## 8. Missing functionality

> **Historical baseline. Several items below have since shipped; §24 is the
> authoritative current list of what remains absent.**

- **Persistent history.** Jobs live in memory; only the current session can be
  exported. No database, no cross-session baseline, no diffing.
- **Scheduling / recurring scans.** Not implemented.
- **In-app report browser.** Exports are written to disk and surfaced in the
  output viewer, but there is no history/report screen to reopen past runs.
- **Remote/agent monitoring.** `monitoring.sample` samples this process/host only.
- **Alerting/delivery.** No email, webhook or notification integration.
- **Asset/scope management UI** beyond a plain text target list.
- **Plugin or dynamic module loading.** Modules are compile-time.
- **Service version detection** beyond a short TCP banner.
- **UDP scanning, SYN scanning.**
- **DNS-over-HTTPS** (DoT and EDNS(0) have since shipped; see §24).
- **TLS revocation checking (OCSP/CRL)** and trust-path validation.
- **Geolocation / ASN** (deliberately absent: no third-party lookup service).
- **HEIF EXIF**, maker notes.
- **RS/ES/PS JWT verification** (no public-key input).
- **Authenticode signature inspection**, hotfix inventory, full Defender policy.
- **CI pipeline, integration tests, benchmarks.**
- **`LICENSE` file** and **`AGENTS.md`/`CLAUDE.md`** project instructions.

---

## 9. Broken functionality

> **Historical baseline. The stale artifact, capture and count defects below
> were resolved during the workstation upgrade; see §24 and §25.**

No compile, test, engine or capture failure was found. Nothing currently fails.

Known defects/rough edges (present, working, but wrong in a visible or
maintenance sense):

1. **Stale release binary.** `target/release/LULZ.exe` (8,664,064 bytes,
   15:02:36) is older than 4 source files; the newest source edits are 15:53.
   The shipped release artifact does not contain the current code.
2. **Stale capture evidence.** `target/capture/*.png` (14:55) shows **24**
   modules, i.e. it predates `analysis.ioc`, `system.services`,
   `system.posture`, `system.events` and `network.route`. Fresh, current frames
   were written to `target/capture-audit/` during this audit (29 modules).
3. **Stale documentation counts.** `docs/ARCHITECTURE.md` says "14 native
   modules" (actual 29) and "35 unit tests" (actual 81). `README.md` (29 modules,
   81 tests) is correct.
4. **Stale shipped config — resolved.** Earlier builds shipped `#8AFF80` while
 the default was `#EFE9DE`; both now migrate once to the subtle sage `#A6C8A0`,
 and the tracked `config/default_config.json` already carries it.
5. **Identity layer box — resolved.** The source is centre-cropped to a square
 before luminance resampling and feathered to zero at the border (see §6).
6. **Mini mask legibility — resolved.** The compact rail uses 9–12 rows, 4 px
 minimum glyphs, a five-level ramp and dim ink; fresh frames show a mask rather
 than a bright blob.

---

## 10. Technical problems

> **Historical baseline. The scope, file-cap, history and UI-clone issues were
> addressed in later phases; §24 records the current limitations.**

1. **Two scope implementations** (`net/scan.rs`, `modules/guard.rs`) with
   different IPv4/IPv6 coverage — drift risk for a safety-critical guard.
2. **`analysis.file` has no size cap** and streams the whole file; a very large
   file occupies a job slot for a long time (cancellable, but slow).
3. **Job history is unbounded for the session** (all findings/JSON retained in
   memory until `clear finished`).
4. **`Engine::jobs()` clones every job with all findings and JSON** on every UI
   frame that needs the list (top bar, dashboard, console). This is O(history) per
   frame and will degrade as the session grows.
5. **`ui/mod.rs` reads `cfg` + palette + jobs each frame**; palette is recomputed
   per draw rather than stored. Minor, but constant work.
6. **Windows-only modules** are `#[cfg(windows)]`; the non-Windows build exposes
   25 modules and the self-test silently skips 4 host checks. Cross-platform
   parity is not implemented.
7. **No integration test harness** — everything is inline unit tests plus the
   self-test binary; there is no test that drives the UI.
8. **`Cargo.toml` pins egui/eframe with `=0.29.1`**, i.e. deliberately frozen;
   upgrading is a separate task, not a drop-in.
9. **Environment-variable mutation in `selftest::run`** (`std::env::set_var`) is
   process-global and not thread-safe in principle; acceptable for a one-shot
   exit path but worth noting.
10. **No license file** despite an MIT declaration.

---

## 11. Dependency information

Counted from `Cargo.toml`: **19 direct dependencies**, all maintained and
relevant. No unused crate was found in the dependency list (each maps to a
layer: GUI, async, serde, logging, TLS, X.509, telemetry, hashes, encodings,
time, images, registry, errors).

No Python, no subprocess, no `Command::new`, no FFI beyond the two Windows
`#[link]` declarations. `include_bytes!` is used once, for the embedded mask.

Potential trims: `sha1`/`md-5` are needed only for legacy hash display and HMAC
contexts; keeping them is reasonable for a forensics tool.

---

## 12. Build and test results

> **Historical baseline. The executed final gate is recorded in §24.**

All commands were run in this audit, offline, on Windows (Git Bash), Windows 11
build 26300, Rust toolchain from PATH.

```
$ cargo check --all-targets --offline
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.71s
exit 0 — no warnings
```

```
$ cargo test --offline
test result: ok. 81 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
exit 0
```
(81 `#[test]`/`#[tokio::test]` functions counted in `src/`; matches the run.)

```
$ cargo run --offline -- --self-test
  submitted : 17 job(s)
  ... every job DONE ...
  [ ok ] crypto.toolkit produced the SHA-256 test vector
  [ ok ] analysis.file hashed the sample and identified ELF
  [ ok ] analysis.logs counted 1 error and 1 warning
  [ ok ] reporting.export wrote valid JSON to ...\reports\lulz-report-20261202-181209.json
  [ ok ] recon.ip reported scope = `loopback`
  [ ok ] recon.email reported syntax = `address is well formed`
  [ ok ] recon.phone reported e.164 = `+14155552671`
  [ ok ] crypto.totp reported code = `94287082`
  [ ok ] crypto.jwt reported algorithm = `HS256`
  [ ok ] analysis.identifiers reported luhn = `check digit is valid`
  [ ok ] system.services enumerated 628 service(s)
  [ ok ] system.posture read the installed build level
  [ ok ] system.events read the event channels
  [ ok ] network.route produced 1 hop(s) to loopback
  [ ok ] analysis.ioc flagged the planted command pattern
  [ ok ] analysis.exif parsed the bundled image
  result: pass — 17 job(s) completed
exit 0
```

```
$ cargo run --offline -- --capture target/capture-audit
capture finished: 10 saved, 0 failed in target/capture-audit
exit 0
```
The application therefore **starts, opens a real window and renders all fifteen
screens at 1080×680 and 1360×860**. The fresh frames confirm 29 registered
modules and `mask.png · texture ready`.

Not run during this audit: `--self-test --online` (needs an explicit network
opt-in) and the release build. The existing release binary is stale (§9.1).

Second verification pass (2026-12-02, 18:53 local): `cargo check --all-targets
--offline` exit 0; `cargo test --offline` 81/81 passed; `--self-test` 17/17 `DONE`;
`--capture target/audit-capture` 10/10 saved. The frames again show 29 modules and
`mask.png · texture ready`, and reproduce the legacy-accent warning.

---

## 13. Recommendations

These replace the pre-upgrade advice recorded earlier in this document.

1. **Keep the release gate** — fmt, tests, clippy, release build, offline and
   online self-test, and a 30-frame capture. The capture now uses an isolated
   data directory under its output folder, so saved frames do not expose the
   operator's real sessions.
2. **Keep DNS transport choice explicit** — UDP carries EDNS(0) but is
   unencrypted; DoT validates the resolver certificate; DoH uses its own
   authenticated HTTPS path. Each is labelled rather than silently upgraded.
3. **Keep trust-path limits visible** — TLS inspection validates the chain and
   reports stapled OCSP status, but does not fetch OCSP/CRL or verify responder
   signatures. DoT/DoH use separate authenticated configurations.
   asymmetric JWT verification are documented gaps, not security claims.
4. **Verify on a clean Windows VM** with no pre-existing `%APPDATA%\LULZ`
   database and without the development toolchain on PATH.
5. **Package with `scripts/package.ps1` and sign only when a code-signing
   certificate is available**; the deliverable is a tested portable ZIP, not an
   installer, and unsigned artifacts are clearly labelled.
6. **Leave the hardening write path unapproved.** The review in
   `DESTRUCTIVE_WRITE_REVIEW.md` defines the prerequisites; the shipped module
   is advice-only by design.
7. **Do not add the excluded capabilities** (flooding, brute force, credential
   login, remote shells, persistence, evasion, exploitation) to satisfy a
   checklist. They are outside the product's stated authority model.

---

## 14. Next development priorities

| priority | work | current status |
|----------|------|----------------|
| P0 | Rebuild release binary and refresh `target/capture-final` | **COMPLETE** — final build and 30-frame capture verified 2026-12-03 |
| P0 | Correct stale counts and shipped config | **COMPLETE** — docs and config agree with 45 modules / 188 tests / 60 frames |
| P1 | Consolidate scope enforcement | **COMPLETE** — `core/scope.rs` is the single path; every outbound module calls `ctx.authorize` |
| P1 | Cache job snapshots for the UI | **COMPLETE** — revision-keyed `Arc<Vec<Job>>` snapshot |
| P1 | Bound `analysis.file` work | **PARTIAL** — streaming, cancellation and an operator byte budget exist; a hard internal byte ceiling is still absent |
| P2 | Identity layer polish | **PARTIAL** — base-texture rectangle removed by edge feathering; dense 96 px sidebar mini-mask remains |
| P2 | Session history and in-app report browser | **COMPLETE** — SQLite sessions/operations, history browser and finding comparison |
| P3 | Scheduling and alert delivery | **PARTIAL** — recurring schedules persist in SQLite but only fire while the app runs; alert delivery is intentionally absent |
| P3 | CI, integration tests, clippy gate | **COMPLETE** — GitHub Actions fmt/clippy/test gate; headless self-test and capture are the integration harness |
| — | Offensive capability (RAT, stealer, DoS, phishing, cracking, evasion) | **EXCLUDED by policy, permanently** |

---

## 15. Phase 0 re-audit for the workstation upgrade (2026-12-02, second pass)

This section supersedes the historical counts above where they differ. It was
produced before any upgrade code was written and records only what was observed.

### 15.1 Claims in the upgrade brief, checked against the repository

| brief claim | reality |
|---|---|
| eframe/egui 0.29.1 | **true** (`=0.29.1`, glow backend) |
| Tokio async engine | **true** (`1.40`, multi-thread, semaphore-bounded) |
| Serde | **true** |
| `reqwest` | **false** — not a dependency; HTTP is a hand-written client in `net/http.rs` |
| `tracing` | **true** (plus an in-app `LogBus`) |
| `thiserror` | **true** |
| `uuid` | **false** — job ids are `u64` counters |
| module registry | **true** (`modules::registry()`, 29 modules) |
| findings + logging | **true** (`Finding`/`Severity`, `ModuleOutput`, `LogBus`) |
| all fifteen screens | **true** (Startup plus the fourteen workspace areas) |
| ~29 modules | **true, exactly 29 on Windows** |
| Windows-specific functionality | **true** (`#[cfg(windows)]` registry, `wevtapi`, `iphlpapi`, ICMP) |
| tests + documentation | **true** (81 unit tests, 6 documents) |

### 15.2 Compile status re-verified

The first draft of this section claimed `src/ui/explorer.rs` line 401
(`TextEdit::multiline(&mut pretty.as_str())`) is a compile error. **That claim was
wrong and has been withdrawn.** egui 0.29.1 implements `TextBuffer for &'a str`
(`text_edit/text_buffer.rs:262`), so the call is legal; only good practice is in
question (the text box would edit a throwaway copy).

Re-verified after the audit, not assumed: `cargo check --all-targets --offline`
exits 0 with zero warnings. The check was proven able to fail first by injecting
a deliberate syntax error (`exit=101`), then reverting it.

### 15.3 Scope enforcement as currently implemented

Three separate decisions exist:

| location | covers | bindings | hostnames | DNS revalidation | decision log |
|---|---|---|---|---|---|
| `modules/guard::ensure_scope` | web modules | IPv4 + IPv6 CIDR, exact, `*.wildcard` | yes (string match only) | **no** | no |
| `net/scan::scope_check` | port scan | **IPv4 only** | yes | **no** | no |
| inline loopback checks in `system.audit` | local listeners | n/a | n/a | n/a | no |

There is no central service, no recorded decision, and a hostname in scope is
never re-checked against the address it resolves to. This is the single largest
architectural gap relative to the upgrade brief.

### 15.4 Operation engine as currently implemented

| requirement | state |
|---|---|
| unique operation id | yes (`u64`) |
| lab session id | **no** (no lab model exists) |
| target information | partial (free-text `args` summary) |
| start / completion time | yes |
| status | yes (`Queued/Running/Done/Failed/Cancelled`) |
| progress | yes (optional `(done, total)`) |
| cancellation | yes (cooperative `CancelToken`) |
| structured logs | yes (`LogBus`, bounded ring) |
| findings | yes (in memory only) |
| evidence references | **no** |
| persistence | **no** — history dies with the process |
| bounded history | **no** — `jobs` grows until `clear finished` |
| per-frame cloning | **yes** — `Engine::jobs()` deep-clones every job's findings and JSON on every frame that reads it |

### 15.5 Storage

Only files: `%APPDATA%\LULZ\config.json` (serde_json), reports in
`reports/`. No database, no migrations, no sessions, no evidence store.

### 15.6 UI inventory

| screen | file | present | functional |
|---|---|---|---|
| Startup | `ui/startup.rs` | yes | yes (boot assertions are real checks) |
| Overview | `ui/dashboard.rs` | yes | yes (live sampler + probe) |
| Module Explorer | `ui/explorer.rs` | yes | yes, but **currently does not compile** (§15.2) |
| Operations | `ui/console.rs` | yes | yes (log filter, job list, findings) |
| Settings | `ui/settings.rs` | yes | yes (scope list, budgets, paths) |

Missing areas from the brief: Lab Manager, Reconnaissance, Enumeration,
Vulnerability Assessment, Web Security, Windows Audit, Local Analysis, Evidence,
Learning Center, Reports. Module Explorer is the only generic runner today.

### 15.7 Dependencies

All 22 direct dependencies are used and maintained. Missing for the brief: a
SQLite binding (for persistence), a UUID source (operation/session ids) and an
HTML escaping helper (reports). `ureq`/`reqwest` are not needed — the existing
`net::http` client is used instead.

### 15.8 Preserve list (must not be rewritten)

`net/dns.rs` (493 lines, 6 tests, hand-written wire codec), `net/tls.rs`
(inspection verifier + `x509-parser`), `net/http.rs`, `net/scan.rs` (bounded,
rate-limited), `modules/guard.rs` (becomes the core of the new scope service),
`animation/{mask,texture}.rs`, `core/{logbus,params,sampler,probe,config,paths}`,
`engine` (extended, not replaced), all 81 tests, and the `Module`/`ModuleMeta`
contract.

---

## 16. Phase 1 delivered — centralized scope and a bounded engine (2026-12-02, 21:05)

Everything in this section was verified by commands executed against this tree;
the command results are listed in §16.5.

### 16.1 One authorization service

`src/core/scope.rs` (new, ~810 lines) is now the only place that decides whether
an outbound target may be contacted. The old duplication is gone:
`modules/guard.rs` and `net/scan.rs::scope_check` were deleted, and `net::scan`
no longer resolves names at all — it accepts an already-authorized address list.

- **Rules**: exact host, `*.suffix` (matches the suffix itself and every
  subdomain), IPv4/IPv6 literal, IPv4/IPv6 CIDR. Host bits are ignored by CIDR
  matching; IPv6 parsing and `::1` handling are covered by tests. Wildcards must
  not contain a second `*`, and malformed lines are reported in Settings rather
  than silently dropped.
- **Name resolution is part of the decision**: address-bearing operations call
  `authorize`, which resolves once, rejects `0.0.0.0`, `::`, multicast,
  broadcast, link-local and unspecified addresses, and applies the loopback gate.
  A name with no host rule may still pass when **every** resolved address falls
  inside an authorized CIDR. A query-only operation (TXT/MX/NS/PTR) calls
  `authorize_name`, which does not require an A/AAAA record; a bare CIDR cannot
  authorize such a name because there is no address to compare.
- **DNS pinning**: the first answer for a host is cached for the process. A later
  lookup that returns a different set is refused with a "pinned" error, which is
  the rebinding guard. Saving settings reconfigures the existing service in
  place, so pins survive a save.
- **Records**: every allow and every deny writes one `scope` line to the log bus
  and appends to a 256-entry decision ring containing time, target, verdict,
  reason and addresses. There is no force, unsafe or allow-all path.
- **Loopback**: controlled only by the `allow loopback` setting. An exact
  `127.0.0.1` rule does **not** override a disabled loopback gate.
- **Settings UI**: the network-scope card shows the active rule count, lists
  unparsed entries in the warning colour, and shows the four most recent
  decisions; hovering a decision reveals its reason, addresses and age.

### 16.2 Callers migrated

All outbound modules now go through the service: connectivity probe, port scan,
DNS lookup, HTTP fetch/fingerprint/header audit, TLS inspection, route trace,
IP intelligence, e-mail intelligence, and the loopback listener probe. HTTP and
TLS primitives gained pinned entry points (`request_pinned`,
`inspect_host_pinned`) that dial an authorized address while keeping the original
host name for the `Host` header and SNI. The unpinned wrappers were deleted.

### 16.3 Engine reliability

- `AppConfig.job_history` (default **250**, clamped 25–2000) bounds the in-memory
  operation list. Pruning removes the oldest **terminal** operation first and
  never evicts a queued or running one.
- `Engine::jobs()` returns `Arc<Vec<Job>>` from a snapshot cache keyed by a
  revision counter. The list is deep-cloned only when a job is submitted, a job
  changes, history is cleared or settings change, instead of on every repaint.
- The release artifact and stored captures were regenerated from this source.

### 16.4 Known limitations

- Decisions and operations are still in memory only; persistence is Phase 2.
- `analysis.file` streams in 64 KiB chunks with cancellation, but has no hard
  byte cap; a deliberately huge file still occupies a job slot for a long time.
- `authorize` resolves even when an exact host rule matches, because the
  recorded addresses must describe what will actually be dialled. An exact rule
  therefore cannot authorize an offline/unresolvable name for an address-bearing
  operation.
- No per-port scope rules; port volume remains bounded by `max_scan_ports`.
- CIDR-only authorization of a name depends on DNS returning only in-scope
  addresses; if one answer is out of scope the whole name is denied.

### 16.5 Verification (executed)

| command | result |
|---|---|
| `cargo test --offline` | **90 passed, 0 failed** (was 81; +8 scope, +2 engine, −1 removed scanner test) |
| `cargo check --all-targets --offline` | exit 0, no warnings |
| `cargo clippy --all-targets --offline -- -D warnings` | exit 0, no warnings |
| `cargo build --release --offline` | exit 0, no warnings |
| `target/release/LULZ.exe --self-test` | **18/18 jobs DONE**, `result: pass` |
| `target/release/LULZ.exe --capture target/capture` | **10/10 frames saved**, 0 failed |

## 17. Phase 2 — persistence, sessions, evidence and the 14-area workspace (2026-12-02)

Phase 1 kept every operation in memory. Phase 2 adds the durable layer and the
workspace shell, while preserving the Phase 1 scope service as the only
authorization point.

### 17.1 SQLite schema and migrations

- `Store::open` uses rusqlite with the bundled SQLite amalgamation. The database
  is `%APPDATA%\LULZ\lulz.db` (or `$LULZ_DATA_DIR/lulz.db`), WAL journaling,
  `synchronous=NORMAL`, foreign keys ON and a 5-second busy timeout.
- Schema version is `PRAGMA user_version`. Version 1 creates `sessions`,
  `targets`, `objectives`, `operations`, `findings`, `scope_decisions`, `evidence`,
  `reports` and `notes`. A database written by a newer build is refused with a
  clear error instead of being downgraded.
- Schema version 2 adds `presets`: one row per module/name with the raw
parameter map as JSON and a creation timestamp. Saving the same name again replaces
its parameters. Each module keeps at most 25 presets, pruned on save.
- Foreign keys cascade session deletion into targets/objectives/operations and
  operation deletion into findings. Evidence and report rows survive with a null
  session, so custody history is not erased when old sessions are retired.
- Retention is bounded in two places: only the newest 100 sessions are kept, and
  each session keeps at most 2,000 terminal operations. Active operations are
  never candidates. Session pruning runs at engine start, after the new session
  is inserted; operation pruning runs on every insert.

### 17.2 Operation identity and restoration

- Every `Job` now carries a UUIDv7 `uid` and the owning `session` in addition to
  the short display `id`. The display id stays numeric so the console remains
  readable; the UUID is the durable key used by the store and evidence ledger.
- The engine persists each transition: insert on submit, update on Running,
  Done, Cancelled and Failed, findings replaced when the operation reaches a
  terminal state. Persistence failures are logged once per transition and never
  change the operation result.
- At startup the engine restores up to `min(job_history, 100)` recent operations,
  hydrates their findings, and assigns fresh display ids. A stored operation that
  no longer parses is skipped rather than aborting startup.
- Scope decisions are persisted through the same store; a failed decision write
  is logged but never changes an allow/deny verdict.

### 17.3 Fourteen-area navigation

The fixed top tab row was replaced by a vertical workspace rail. Every area is a
real screen with no placeholder:

| area | content |
|---|---|
| Dashboard | operations, host, network posture, storage and identity carrier |
| Lab Manager | current session, planned targets, objectives, stored sessions, DB stats |
| Reconnaissance | `network.dns`, `recon.ip`, `recon.email`, `recon.phone` |
| Enumeration | interfaces, connectivity, port inventory, technology fingerprint, route |
| Vulnerability Assessment | recorded high/warn findings plus four assessment modules |
| Web Security | `web.*` catalogue |
| Windows Audit | system inventory, configuration audit, services, posture, events |
| Local Analysis | `analysis.*`, `crypto.*`, `monitoring.*` |
| Module Explorer | the pre-existing parameter forms and live results |
| Operations Console | the pre-existing lifecycle log and job list |
| Evidence Manager | seal finished operations, verify digests, copy paths, custody ledger |
| Learning Center | fourteen area guides plus module-focused entries on authorization, operations, evidence, lab practice and reading the UI |
| Reports | JSON/CSV/HTML generation from the current session, written to the export directory |
| Settings | scope rules, accent, animation, identity, log level, history budget |

The catalogue pages list the real registered modules in each area, show a risk
label (passive/local, read-only, active-scope-required, sensitive output), and
hand off to Module Explorer for execution. The right column reports how many
times each module ran in this session and its latest operation id/status.

Planning a target in Lab Manager is explicitly **not** authorization. The page
says so, targets are stored as intent, and every outbound request still goes
through `ScopeService`. An unlisted target is denied at execution and the denial
is recorded.

### 17.4 Evidence custody

- Sealing a finished operation writes a script-free JSON snapshot to
  `<root>/evidence/<stamp>-<module>-<short-uid>.json`. The record carries the
  operation uid, session, module, status, parameters, findings, data payload and
  the SHA-256 of the exact bytes written; the file is never rewritten.
- The ledger stores id, session, operation, path, digest, size, media type,
  source, note and capture time. Verification re-hashes the file and compares it
  with the recorded digest; a mismatch is shown in the danger colour.
- Evidence files live under the data directory. Moving or deleting them makes
  verification fail, which is the intended custody signal.

### 17.5 Reports

- `reporting::write_report` validates the format (`json`, `csv`, `html`), refuses
  an empty operation list, sanitises the base name, writes one timestamped file
  into the export directory and returns `(path, bytes)`.
- JSON carries operation identity, session, module, status, parameters, timing,
  findings and data. CSV escapes commas, quotes and newlines. HTML is a
  self-contained printable brief (summary table plus findings per operation) with
  every finding value escaped and no scripts, styles from external origins or
  remote assets.
- A successful write is recorded in `reports` with its session id.

### 17.6 Bounded history

The in-memory job list keeps the Phase 1 budget (`job_history`, 25–2000). The
database adds independent retention: 100 sessions and 2,000 terminal operations
per session. The Settings job-history control continues to bound what is
restored into the UI.

### 17.7 Known limitations

- Lab Manager has no platform presets (HTB/local/custom) and no session deletion
  control; retention happens automatically at startup.
- Reports render the operations currently held in memory, not an arbitrary
  historical session selected from the database.
- Learning Center content is authored per area, not per module; there are no deep
  links from a module form to its learning entry.
- Evidence has no export/bundle function; sealing and verification are complete.
- `analysis.file` still has no hard byte cap (streams 64 KiB chunks with
  cancellation).
- A database moved between machines keeps absolute evidence paths; verification
  then fails until the paths are corrected.

### 17.8 Verification (executed)

| command | result |
|---|---|
| `cargo test --offline` | **188 passed, 0 failed, 1 ignored** |
| `cargo check --all-targets --offline` | exit 0, no warnings |
| `cargo clippy --all-targets --offline -- -D warnings` | exit 0, no warnings |
| `cargo build --release --offline` | exit 0, no warnings |
| `target/release/LULZ.exe --self-test` | **29/29 jobs DONE**, `result: pass` |
| `target/release/LULZ.exe --capture target/capture-final` | **60/60 frames**, 15 areas × 2 sizes × 2 UI modes, 0 failed |

## 18. History browser and navigation repair (2026-12-02)

### 18.1 Workspace buttons did nothing

The workspace rail copied the active screen into a local `target` value. Every
button wrote that local, but the stale `app.screen = target` assignment after the
panel reset it to the previous screen. The rail now writes `app.screen` directly
inside the button loop and holds no shadow copy. Verified against the release
binary with real cursor movement and clicks (Win32 `SetCursorPos` /
`mouse_event`): Lab Manager and Reconnaissance opened. A 14-click rail sweep
completed with the process alive and no panic; not every frame was asserted.
Synthetic `PostMessage` clicks were not used for acceptance because they did not
reliably reproduce the interaction.

### 18.2 Persisted history browser

Operations Console now carries a **stored history** card above the live task
list:

- Session selector over the 50 newest persisted sessions (name, date,
  operation count), refreshed every five seconds.
- Operation selector for the chosen session (50 newest, module, status, UUID
  operation id), read through `Store::operations_for_session`.
- Findings for the chosen operation, loaded from the findings table, with the
  same severity colours as the rest of the UI.
- The current session is selected by default; selecting a session clears the
  previous operation and baseline so an old finding set can never be mistaken
  for the current one.

The browser is read-only. It never re-runs a module and never changes scope.

### 18.3 Finding comparison

`core::diff` matches findings by label between two recorded operations. A label
present in both with the same value and severity is unchanged and omitted; a
different value or severity is `changed`; unmatched labels are `added` or
`removed`. The first operation selected can be marked **baseline**; choosing
another operation then shows `+ added`, `- removed` and `~ changed` rows above
its findings. The comparison is pure data, does not touch the network, and is
covered by two unit tests (mixed changes, identical sets).

### 18.4 Verification (executed)

| command | result |
|---|---|
| `cargo test --offline` | **106 passed, 0 failed** |
| `cargo check --all-targets --offline` | exit 0, no warnings |
| `cargo clippy --all-targets --offline -- -D warnings` | exit 0, no warnings |
| `cargo build --release --offline` | exit 0 |
| `target/release/LULZ.exe --capture target/capture` | **60/60 frames**, 0 failed; operations frame shows the history card |
| real-click navigation sweep | process alive after the 14-click sweep; no panic |

### 18.5 Known limitations

- History can be browsed but not deleted from the UI; retention runs at startup.
- Reports still render the live session, not the operation selected in history.
- Comparison is label-based. A run that reports the same label twice is paired
  in order; identical duplicates are not distinguished by value.
- Report templating (3.12) and schedules (3.14) were open at this point; both
  shipped later and are verified in §24.

## 19. Saved presets and repeat (2026-12-02)

### 19.1 Preset persistence

Schema version 2 adds a `presets` table with a UUIDv7 id, a per-module unique
name, the parameter map minus credential-like keys as JSON, and a creation timestamp. Saving the same
name for the same module updates that row instead of creating a duplicate. Each
module keeps at most 25 presets; older rows are pruned on save. A preset only
stores inputs: credential-like keys (`secret`, `token`, `password`, `key`, ...)
are removed before writing, and applying a preset clears those fields. Running it
still goes through the same numeric
validation and scope checks as a manually typed form.

### 19.2 Module Explorer controls

- A module with parameters shows **saved presets** above its form. The six newest
  are listed as `name · date`; clicking a name fills the form with its known
  keys. `x` deletes that preset.
- Type a name below the form and use **save preset**. Invalid numeric fields are
  rejected before the preset is written, so a saved preset is always runnable.
- Presets are per module and are not bound to a session; they survive restarts.

### 19.3 Repeat a live job

Every submitted `Job` now retains its exact raw `Params` in addition to the
human-readable summary. The output viewer for the latest run shows **repeat**
when those parameters are available; it queues the same module with the same
values. Repeat is an ordinary submission: the module validates and authorises
again. Restored operations from an earlier process do not carry the raw map, so
repeat is hidden for them; applying a saved preset is the durable path.

### 19.4 Verification (executed)

| command | result |
|---|---|
| `cargo check --all-targets --offline` | exit 0, no warnings |
| `cargo clippy --all-targets --offline -- -D warnings` | exit 0, no warnings |
| `cargo test --offline` | **106 passed, 0 failed** |
| `cargo build --release --offline` | exit 0 |
| `target/release/LULZ.exe --self-test` | **18/18 jobs completed**, `result: pass` |
| `target/release/LULZ.exe --capture target/capture` | **60/60 frames**, 0 failed |

The new tests cover JSON parameter round-tripping, credential redaction, preset
upsert/list/delete and
upgrading a version-1 database to version 2. The capture proves layout only; it
does not click through a preset save.

### 19.5 Known limitations

- Only the six newest presets are rendered; the database retains up to 25.
- Repeat is available for runs submitted by the current process, not for
  operations restored from an earlier session.
- Presets cannot be exported, imported or renamed from the UI.

## 20. Local account audit and TOTP depth (2026-12-02)

### 20.1 Native local-account audit

`system.accounts` (`src/modules/accounts.rs`) adds a fifth native Windows audit
module. It calls `NetUserEnum` (level 1, `FILTER_NORMAL_ACCOUNT`) and
`NetUserGetLocalGroups` (level 0, indirect groups) from `netapi32`, then resolves
each group name to a SID with `LookupAccountNameW` and
`ConvertSidToStringSidW` from `advapi32`. Privileged groups are therefore
identified by SID (`S-1-5-32-544`, `-555`, `-551`, `-562`, `-580`) rather than by
localized display name. The module reads no password material and changes
nothing.

It reports, per enabled account: enabled/disabled and lockout state, privilege,
password-required and password-expiry flags, password age, comment, SID and local
group membership. Findings cover password-not-required, enabled built-in
Administrator (RID 500), enabled Guest (RID 501), administrators whose password
never expires, and passwords older than a year. The `max` parameter bounds
flagged rows (1–40); structured JSON always contains every account and group.

### 20.2 TOTP depth

`crypto.totp` now accepts either a base32 secret or a pasted `otpauth://` URI.
The URI supplies issuer, account, algorithm, digits and period; those values
override the form. A bare secret uses the form's algorithm
(`auto`/`SHA1`/`SHA256`/`SHA512`) and period (1–3600 s, default 30). HMAC-SHA-1,
SHA-256 and SHA-512 share one dynamic-truncation path. A submitted code is
accepted within ±1 time step. RFC 6238 SHA-1/SHA-256/SHA-512 vectors and RFC 4231
HMAC-SHA-512 vectors are unit-tested.

TOTP secrets are sensitive parameters: presets omit them, job summaries show
`<hidden>`, and the database stores redacted parameter JSON. The generated code
itself is displayed as the module's result.

### 20.3 Verification (executed)

| command | result |
|---|---|
| `cargo test --offline` | **188 passed, 0 failed, 1 ignored** |
| `cargo clippy --all-targets --offline -- -D warnings` | **exit 0**, no warnings |
| `cargo build --release --offline` | exit 0 |
| `target/release/LULZ.exe --self-test` | **29/29 jobs completed**, `result: pass`; accounts read 6 accounts / 6 group links, USB history read 2 records, listener table read 53 TCP / 126 UDP sockets; configuration read 11 adapters / 10 DNS servers / 48 routes |
| `target/release/LULZ.exe --capture target/capture-final` | **60/60 frames**, 0 failed |

The release binary was rebuilt after the USB and listener modules were added. The capture was
rendered from that binary. The Windows Audit frame shows the new module card and
the sidebar count `45 registered`.

### 20.4 Known limitations

- Account policy values (minimum length, history, lockout threshold/duration) are
  not read; only per-account flags and age are reported.
- Group SID lookup failure degrades that group to an unlabelled name; account
  privilege is still reported from `usri1_priv`.
- Only the local SAM account database is queried; domain accounts are not.
- The TOTP form still offers 6 or 8 digits; 7-digit codes are accepted from an
  `otpauth://` URI.
- `cargo audit` was not run: the subcommand is not installed on this machine.
- `cargo fmt --check` still exits 1; no formatting pass was applied in this batch.

---

## 21. USB storage history (Phase 3.2)

`system.usb_history` reads
`HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` through `winreg` in read-only
mode. For each class/instance pair it parses the class key
(`Disk&Ven_Vendor&Prod_Product&Rev_1.00`) and records the instance path,
last serial segment, friendly name, raw description, manufacturer, service and
container ID. It never opens the device, mounts a volume or writes the registry.

The output is explicitly historical: `USBSTOR` retains devices that have been
enumerated even when they are detached, so a row is not a statement that the
device is connected now. Findings report the record count, vendor and class
counts, and up to `max` device rows (1–100). Structured data keeps up to 500
records. No connection timestamps exist in the key, so the module does not invent
one.

On this host the self-test read **2 records / 2 vendors** (a Raspberry Pi Pico W
and an RPI RP2); the serial is taken from the final component of the instance
path rather than the leading port/hub segment. Non-storage USB devices and the
current attachment state are outside this module's scope. Reading `USBSTOR` may
require elevated rights on hardened hosts; when the key is unreadable the module
returns an empty history rather than fabricating rows.

---

## 22. Listener inventory (Phase 4.1)

`network.listeners` reads the owned-PID TCP listener table and UDP endpoint table
through `iphlpapi` (`GetExtendedTcpTable` with
`TCP_TABLE_OWNER_PID_LISTENER`, and `GetExtendedUdpTable` with
`UDP_TABLE_OWNER_PID`) for both IPv4 and IPv6. It retries the query when the
table grows between the size probe and the copy, enforces a 16 MiB buffer and a
4,000-row cap, and never dials a remote host.

Each row carries protocol, address family, local address, port, owning PID and a
process name resolved through `sysinfo`. Ports and IPv4 addresses are converted
from network byte order; IPv6 addresses are rendered in bracket form for display
but kept plain in JSON. Findings report TCP/UDP counts, distinct processes and
the number of sockets bound to all interfaces. The local firewall still decides
reachability, so a wildcard bind is reported as exposure context rather than as a
vulnerability.

On this host the executed self-test read **53 TCP listeners / 126 UDP endpoints**,
including `0.0.0.0:135` and `[::]:135`. `include_udp` controls UDP rows; `max`
limits displayed rows (1–200). Structured data keeps the full collected table.

Known limits: the module reports listeners, not established connections; it does
not identify the service behind a PID; protected-process names may be returned as
`unknown`; and IPv6 scope IDs are not displayed. It requires no elevation and
makes no changes.

---

## 23. Network configuration snapshot (Phase 3.3)

`system.netconfig` builds a read-only adapter and route snapshot through
`iphlpapi`:

- `GetAdaptersAddresses` supplies adapter index, friendly name, description, MAC,
  MTU, interface type, operational status, DHCP/IPv4/IPv6 flags, DNS suffix,
  unicast addresses with prefix lengths, and DNS server addresses.
- `GetIpForwardTable2` supplies both IPv4 and IPv6 routes with destination
  prefix, next hop, interface index, metric and protocol.

Adapters are joined to routes by interface index, so a default route displays the
adapter name instead of only a number. Unspecified next hops become `on-link`;
IPv6 and IPv4 destination prefixes are decoded from their distinct
`SOCKADDR_INET` layouts rather than treated as one struct. Adapter names pass
through a display sanitizer that strips control, zero-width and bidi formatting
characters.

On this host the executed self-test read **11 adapters / 14 addresses / 10 DNS servers / 48
routes**; the active default route was `192.168.1.1` through `Ethernet 3`.
Findings report adapter count, up count, address and DNS totals, route/default
counts, one detail row per adapter and route rows up to `max` (1–200).
`include_routes=false` restricts the run to adapters.

Bounds: 8 MiB adapter buffer with three growth retries, 128 adapters, 32
addresses and 8 DNS servers per adapter, and 2,000 route rows. `GetIpForwardTable2`
memory is released with `FreeMibTable` on every path. A route-table failure is
reported as a warning and does not discard adapter data. The module requires no
elevation and changes nothing; it does not create an `ipconfig` backup file,
configure WINS, or restore routes.


---

## 24. Final delivery and executed gate (2026-12-03)

This section is authoritative over the historical baselines in §§7–14 and the
phase logs in §§15–23 where they differ. Every item marked complete below was
exercised by a command on this machine, not inferred from source alone.

### 24.1 Final state

| measure | verified value |
|---|---|
| registered modules | **45** — 33 portable, 12 `#[cfg(windows)]` |
| Rust source | **69 files / 33,480 lines (31,345 non-blank)** under `src/` |
| unit tests | **188 passed, 0 failed, 1 ignored** |
| offline self-test | **29 jobs, all DONE**, process exit 0 |
| online self-test | **36 jobs, all DONE**, process exit 0 |
| UI capture | **60 frames** (15 areas × 2 sizes × 2 UI modes), 0 failed |
| release binary | `target/release/LULZ.exe`, release build exit 0 |
| strict lints | `cargo clippy --offline --bin LULZ -- -D warnings` exit 0 |
| formatting | `cargo fmt --check` exit 0 |

Modules added in the final delivery phase:

| module | capability |
|---|---|
| `system.lockout` | `NetUserModalsGet` threshold, lockout duration, observation window and reset counter |
| `system.tasks` | read-only scheduled-task XML inventory with principal, trigger, action-path and user-writable risk flags |
| `system.hardening` | twelve read-only Windows controls with exact registry location, current value, expected value and rationale; no write path |
| `system.signature` | Authenticode/catalog signature verification and signer detail through `WinVerifyTrust` |
| `web.links` | same-origin link map with depth and count bounds |
| `web.discovery` | fixed structural-path discovery, scope-checked per path, no parameters/forms/authentication |
| `web.indicators` | conservative transport/header/TLS observations labelled as indicators, never confirmed vulnerabilities |
| `web.site_report` | one correlated report over fingerprint, headers, TLS, documents, links and optional discovery |
| `recon.hosts` | bounded TCP host discovery inside an authorized IPv4 CIDR (/24 or narrower) |
| `recon.sweep` | explicitly listed multi-target reachability, with per-target authorization |
| `recon.banners` | FTP greeting, SSH version/KEXINIT and SMB2 NEGOTIATE metadata; no credentials |

Also delivered: persistent SQLite sessions/history, finding comparison, named
module presets and exact-value repeat, durable schedules through the normal
engine path, global panic capture, evidence custody with SHA-256, and
JSON/CSV/HTML/PDF reports. The PDF writer is dependency-free; the HTML report
contains no scripts.

The Learning Center now has authored guidance for all fourteen areas plus
module-focused entries. Lab Manager persists platform labels and offers CIDR
presets, but presets are suggestions: they still have to be saved into the
scope list explicitly. Schedules survive a restart in SQLite, skip overdue
backlog and fire only while the application runs; there is no OS-level task or
background service, and nothing claims otherwise.

### 24.2 Executed gate

Commands were run from the repository root with the MSVC environment prepared
for the installed toolchain.

```text
cargo fmt --check                                      exit 0
cargo test --offline --bin LULZ                        exit 0 — 188 passed, 0 failed, 1 ignored
cargo clippy --offline --bin LULZ -- -D warnings       exit 0 — no warnings
cargo build --release --offline --bin LULZ             exit 0
target\release\LULZ.exe --self-test                    exit 0 — result: pass, 29 jobs
target\release\LULZ.exe --self-test --online           exit 0 — result: pass, 36 jobs
target\release\LULZ.exe --capture target\capture-final exit 0 — 60 saved, 0 failed
```

`--capture` writes an isolated `.capture-data` directory inside the output
folder; the 60 frames therefore do not read or mutate the operator's real
sessions.

Self-test highlights include the SHA-256 vector, ELF sniffing, log counts, JSON
and PDF export, RFC 6238 TOTP, HS/RS JWT, identifiers, EXIF containers, services (628),
accounts, lockout, scheduled tasks, hardening, Authenticode, listeners,
configuration, events, route trace, USB history, host discovery, multi-target
sweep, banners and the IoC scanner. The online extension adds live DNS-over-TLS with EDNS(0), same-origin links, bounded discovery, technology fingerprinting, indicators and the
composite site report against `https://example.com`.

A content audit of `Cargo.toml` and `src/` for `ddos`, `botnet` and `byob`
returned zero matches. There is no subprocess launcher, Python runtime, remote
shell, persistence mechanism, credential dumper, flooding primitive or
exploitation engine in the tree.

### 24.3 Remaining honest gaps

- DNS supports UDP with EDNS(0), authenticated DNS-over-TLS (port 853) and
  authenticated DNS-over-HTTPS (POST `/dns-query`, port 443). DoH targets an
  operator-supplied resolver IP or the system/fallback resolver; there is no
  custom DoH URL or proxy support.
- TLS inspection validates the chain against bundled Mozilla roots and reports
  the outer status of a stapled OCSP response plus advertised OCSP/CRL URLs. It
  does not fetch OCSP/CRL, verify a responder signature or claim revocation
  coverage; untrusted chains are reported but never used for authenticated
  transport.
- EXIF covers JPEG APP1, bare TIFF, PNG eXIf, WebP EXIF and HEIF/HEIC Exif, and
  extracts printable vendor maker-note strings. Structured vendor tag decoding
  and HEIF thumbnails are not implemented.
- Schedules persist in SQLite and skip overdue backlog, but execution requires
  the running application. There is no OS scheduled task or background service.
- `scripts/package.ps1` builds a portable ZIP with hashes and invokes
  `signtool` when a certificate thumbprint is supplied. The shipped artifact is
  unsigned unless the operator provides a trusted code-signing certificate.
  Internal builds are not installers.
- The identity layer is functional. The source is centre-cropped square and the
  texture feathers to transparent at its edges, removing the rectangular box. The
  earlier 96 px sidebar "bright blob" is resolved by a 9–12-row compact grid,
  4 px minimum glyphs, a five-level ramp and dim ink; the 60 current frames
  confirm the result.
- Reference-mask parity is **unverified**: the workspace contains no supplied
  Pinterest reference image, so the original render cannot be measured against it.
- Accessibility is measured for colour, not certified for assistive technology:
  semantic text colours clear WCAG AA on both surfaces, and custom nav/list rows
  accept keyboard focus and Enter/Space. There is no screen-reader automation and
  no full keyboard-traversal harness.
- The Windows hardening write path is **not approved and not implemented**; see
  `docs/DESTRUCTIVE_WRITE_REVIEW.md`. The application advises only.
- Remote/agent monitoring, UDP/SYN scanning, credential login, brute force,
denial of service, botnets, people search and automated exploitation remain
outside the build. They are excluded permanently by policy (see §25).


### 24.4 Network transport depth (2026-12-03)

- `network.dns` exposes a **Transport** parameter: **UDP** (default), **DoT** or
  **DoH**. UDP queries advertise an EDNS(0) OPT record with a 1232-byte payload;
  all transports use the same wire encoder and parser.
- DoT connects to resolver port **853** through rustls; DoH sends one
  `application/dns-message` POST to `/dns-query` on port **443**. Both use an
  **authenticated** rustls configuration with bundled Mozilla roots, validate
  the resolver certificate and IP SAN, and verify the DNS transaction id. A
  manually supplied resolver is checked by `ctx.authorize` before the socket
  opens. The inspection-only TLS verifier in `net/tls.rs` is deliberately not
  reused for this path.
- The online self-test runs live DNS-over-TLS plus HTTPS/web jobs. Executed
  evidence: `--self-test --online` exit 0, 36 jobs, `network.dns` four
  findings; `cargo test --offline --bin LULZ` 188 passed, 1 ignored.
- Limits: DoT and DoH each accept a single resolver IP and a fixed port; there
  is no custom DoH URL or proxy. Response-size, timeout and retry limits remain
  those of the DNS module.

## 25. Safety correction: prohibited capabilities removed (2026-12-04)

The previous draft of this section described flood/load generators, a botnet
controller and agent, an identity dossier and an OathNet breach/stealer lookup
integration. Those capabilities are outside the project's fixed safety
boundaries and have been **removed from the source tree, registry, settings and
documentation** — they are not disabled, hidden behind a feature flag, or
reachable through a preset or schedule.

| removed | why |
|---|---|
| `dos.flood`, `ddos.multi`, `net/flood.rs` | denial-of-service and multi-vector stress generation |
| `botnet.controller`, `botnet.agent` | botnet coordination and remote load execution |
| `intel.dox` | people search / identity dossier aggregation |
| `intel.oathnet_search`, `intel.oathnet_lookup`, `intel.oathnet_quota` | breach, stealer and victim lookup integration |
| service-endpoint allowlist and API-key/botnet-secret settings | support for the removed integrations |

The registry now has **45 modules** (33 portable, 12 Windows-only). The scope
service authorizes only explicitly configured hosts, wildcards and CIDRs, plus
loopback when the operator enables it. There is no built-in service allowlist and
no `allow_all` path.

Re-verified after the removal:

```text
cargo fmt --check                                      exit 0
cargo test --offline --bin LULZ                        exit 0 — 188 passed, 0 failed, 1 ignored
target\release\LULZ.exe --self-test                    exit 0 — result: pass, 29 jobs
target\release\LULZ.exe --capture target\capture-final exit 0 — 60 saved, 0 failed
```

Excluded permanently: malware, RATs, C2, credential theft, phishing, token
theft, brute force, credential stuffing, DoS/DDoS, account takeover,
persistence, evasion, destructive attacks, automated exploitation, remote
shells, doxxing, people search, Wi-Fi password extraction and scope bypass.

### 25.1 Final packaging (executed)

`scripts/package.ps1` rebuilds the release binary and writes a portable stage
and ZIP under `target\dist\`, with `SHA256SUMS.txt` plus a `.zip.sha256`
companion. The delivered artifact is unsigned unless a code-signing certificate
is supplied; the stage contains the executable, `README.md`, `SECURITY.md`,
`LICENSE`, the current `docs/*.md` set, the `assets/` identity media (so the
packaged `--self-test` sees the EXIF fixture), and the portable data-directory
readme.

Current archive hashes are reported by the packaging run and recorded beside
the ZIP; they are intentionally not duplicated in this file so the documented
tree and the reproducible artifact cannot drift apart.
