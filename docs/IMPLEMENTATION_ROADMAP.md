# LULZ? — IMPLEMENTATION ROADMAP

Baseline: **2026-12-02**, after a verified audit of the 29-module / 14,805-line
Rust application; **re-verified at 21:05** after Phase 1 (check exit 0, 90 tests,
17-job self-test and 10 regenerated capture frames all passed). See
`docs/CURRENT_STATE.md` for the evidence behind each status.

Current verified state after the safety correction: **45 modules**, 69 source files,
**188 tests**, a **29-job** offline self-test (**36** with `--online`) and a clean
fmt/test/clippy/release/capture gate.

Status legend, used exactly as specified:

- **COMPLETE** — verified as working.
- **PARTIAL** — implemented but incomplete.
- **NOT IMPLEMENTED** — absent.
- **BROKEN** — present but not working.
- **UNKNOWN** — not yet verified.

Sizing: **S** ≤ half a day, **M** 1–3 days, **L** > 3 days.

---

## Phase 0 — Audit and baseline *(closed)*

| # | item | status | evidence |
|---|------|--------|----------|
| 0.1 | Full source and asset inspection | COMPLETE | 43 Rust files read/listed, `assets/mask.png` inspected |
| 0.2 | Reference collection inventoried (outside the repo) | COMPLETE | 18 top-level entries, 372 first-party `.py`, 9,991 vendored |
| 0.3 | Compile check | COMPLETE | `cargo check --all-targets` exit 0, no warnings |
| 0.4 | Unit tests | COMPLETE | 81 at baseline; **188 passed, 0 failed, 1 ignored** in the final gate |
| 0.5 | Headless engine verification | COMPLETE | 17/17 jobs `DONE`, exit 0 |
| 0.6 | GUI render verification | COMPLETE | 10/10 frames at two sizes (`target/capture-audit`, re-run to `target/audit-capture`), exit 0 |
| 0.7 | Absence of a Python runtime | COMPLETE | no `.py`, no `Command::new`, no subprocess in `src/` |
| 0.8 | Online network paths (`--self-test --online`) | COMPLETE | 36/36 jobs passed against example.com; scoped and explicitly opt-in |
| 0.9 | Interactive UI behaviour (hover, drag, scroll, focus) | PARTIAL | every screen is exercised in capture; full pointer/keyboard automation is not part of the headless gate |

---

## Phase 1 — Integrity and correctness *(closed)*

| # | item | status | size | notes |
|---|------|--------|------|-------|
| 1.1 | Rebuild `target/release/LULZ.exe` | COMPLETE | S | built 2026-12-02 21:04, exit 0 |
| 1.2 | Regenerate `target/capture/*` from current code | COMPLETE | S | 10/10 frames regenerated from the new binary |
| 1.3 | Correct `docs/ARCHITECTURE.md` counts (29 modules, 90 tests) | COMPLETE | S | README was already correct |
| 1.4 | Fix legacy green accent in `config/default_config.json` | COMPLETE | S | file now the subtle sage `#A6C8A0`; load-time migration covers the old neon green and bone accents |
| 1.5 | Unify scope enforcement | COMPLETE | M | one `core/scope.rs`; `guard.rs` and `scope_check` deleted |
| 1.6 | Cache UI job snapshots behind a revision counter | COMPLETE | M | `Arc<Vec<Job>>` + revision, tested |
| 1.7 | Cap `analysis.file` work (size/chunk budget) | COMPLETE | S | `MAX_ANALYSIS_BYTES` = 256 MiB, refused before opening and re-checked every 64 KiB read; cancellation is honoured between chunks |
| 1.8 | Bound in-memory job retention | COMPLETE | S | `job_history` 25–2000, active jobs never evicted |
| 1.9 | Add `LICENSE` (MIT is declared but missing) | COMPLETE | S | MIT text present at repository root |
| 1.10 | Add `AGENTS.md` / contributor instructions | COMPLETE | S | `AGENTS.md` plus `SECURITY.md` and `docs/DESTRUCTIVE_WRITE_REVIEW.md` |
| 1.11 | Add CI: fmt, clippy `-D warnings`, test, self-test | COMPLETE | M | `.github/workflows/ci.yml` runs fmt, clippy, tests, release build and offline self-test |

**Exit criteria:** a clean release build whose artifact and stored screenshots
match the source, one scope guard, and a green CI run.

---

## Phase 2 — Identity and visual fidelity

The mechanical feature set (texture loading, glyph animation, scanline, noise,
glitch, glow, reduced motion, focus pause) exists. This phase is about it
*looking* like the intended ASCII portrait.

| # | item | status | size | notes |
|---|------|--------|------|-------|
| 2.1 | Texture registration to the glyph block | COMPLETE | — | square centre crop → 96×96 luminance → bilinear sample |
| 2.2 | Animated composition (scanline, CRT noise, glitch band, glow) | COMPLETE | — | visible in frames |
| 2.3 | Reduced motion / unfocused pause / FPS cap | COMPLETE | — | `MaskAnim::advance`, 750 ms repaint |
| 2.4 | Remove the visible rectangle edge of the base texture | COMPLETE | S | texture alpha follows luminance and feathers to zero at the border |
| 2.5 | Crop/fit the source image to the glyph aspect before upload | COMPLETE | S | `square_center` centre-crops to 1:1 before luminance resampling; `center_crop_keeps_a_square_subject_and_removes_side_bars` |
| 2.6 | Re-weight glyph ramp so characters read as characters, not halftone | COMPLETE | M | full grid capped at 34 rows (height/7) and compact mid-tones stretched/quantised to five deliberate levels |
| 2.7 | Sidebar mini-mask legibility at 96 px | COMPLETE | S | compact grid 9–12 rows with 4 px minimum glyphs, centre-cropped texture, dim ink and a five-level ramp; fresh frames show a readable mask, not a bright blob |
| 2.8 | Startup screen identity prominence | COMPLETE | — | centred mask + boot log |
| 2.9 | Dashboard identity prominence | COMPLETE | — | 208 px card, right column |
| 2.10 | Accent decision: bone/red vs the requested subtle green | COMPLETE | S | default is the muted sage `#A6C8A0`; red remains the fixed brand/signal colour; old neon and bone defaults migrate once |
| 2.11 | Supplied reference mask parity check | UNKNOWN | — | no reference file exists in the workspace; parity cannot be measured against an absent image. `assets/mask.png` is an original render |

**Exit criteria:** at both target sizes the identity reads unmistakably as an
ASCII Guy Fawkes mask, with no bounding-box artifact, and the accent choice is
settled in one place.

---

## Phase 3 — Operations workflow

| # | item | status | size | notes |
|---|------|--------|------|-------|
| 3.1 | Async job engine with concurrency limit | COMPLETE | — | `Engine`, semaphore, 1–8 permits |
| 3.2 | Cooperative cancellation | COMPLETE | — | token checked per iteration; cancel per job / all |
| 3.3 | Progress reporting | COMPLETE | — | `(done, total)` from scanner and modules |
| 3.4 | Operations console with filters, follow, copy | COMPLETE | — | bounded `LogBus` |
| 3.5 | Module explorer with validated parameter forms | COMPLETE | — | numeric parse validation before submit |
| 3.6 | Output viewer (findings + JSON) | COMPLETE | — | latest run per module |
| 3.7 | Report export (JSON/CSV) | COMPLETE | — | verified JSON written by self-test |
| 3.8 | Persistent run history across sessions | COMPLETE | — | SQLite operations + sessions; engine restores up to 100 |
| 3.9 | In-app report/history browser | COMPLETE | — | Operations Console browses up to 50 sessions, 50 operations each and their findings |
| 3.10 | Saved job presets / repeat a job | COMPLETE | — | presets persist per module (schema v2); `Job.params` keeps exact raw values for repeat |
| 3.11 | Findings diff between two runs | COMPLETE | — | baseline operation + label-matched added/removed/changed rows; `core::diff` |
| 3.12 | Report templating (HTML/PDF) | COMPLETE | M | JSON/CSV/HTML/PDF from one model; self-test validates a `%PDF-` header |
| 3.13 | Scope/asset editor beyond a text list | COMPLETE | M | multiline input plus parsed-rule rows, valid/invalid counts, explicit invalid entries and per-row removal (the target text remains the source of truth) |
| 3.14 | Scheduled / recurring jobs | PARTIAL | L | durable interval schedules persist in SQLite, skip overdue backlog and route through `Engine::submit`; fire only while the app runs |

**Exit criteria:** met. A session survives restart; a past run is reopened and
compared in Operations Console without leaving the application. A named preset
can be saved/applied, a live job repeated, and PDF report export verified.
Schedules are durable in SQLite but only execute while the application runs;
OS-level background scheduling remains a deliberate gap.

---

## Phase 4 — Capability depth

Modules already deliver their stated behaviour; these are depth upgrades.

| # | item | status | size | notes |
|---|------|--------|------|-------|
| 4.1 | DNS record coverage (A/AAAA/MX/TXT/NS/CNAME/PTR/SOA) | COMPLETE | — | own wire codec, compression + TCP fallback |
| 4.2 | DNS over TLS/HTTPS and EDNS(0) | COMPLETE | — | EDNS(0), authenticated DoT (853) and DoH (POST `/dns-query`, 443) with validated roots and IP SAN |
| 4.3 | Service/version detection beyond a TCP banner | PARTIAL | L | banner read, no probe database |
| 4.4 | UDP and SYN/half-open scanning | NOT IMPLEMENTED | L | connect scan only (deliberate safety default) |
| 4.5 | TLS revocation (OCSP/CRL) and trust-path validation | PARTIAL | L | chain validated against bundled roots; stapled OCSP outer status plus OCSP/CRL URLs reported; no online fetch or responder-signature check |
| 4.6 | HTTP redirect chains and CSP semantic evaluation | PARTIAL | M | one GET, presence-only CSP |
| 4.7 | EXIF for PNG/WebP/HEIF + maker notes | COMPLETE | — | JPEG APP1, bare TIFF, PNG eXIf, WebP EXIF, HEIF/HEIC Exif and printable maker-note strings; structured vendor tags and HEIF thumbnails remain absent |
| 4.8 | JWT RS/ES/PS verification via supplied public key | COMPLETE | — | HMAC + RSA PKCS#1/PSS + ECDSA P-256/P-384; PEM/DER key; RS256 fixture test |
| 4.9 | TOTP `otpauth://` URI parsing, SHA-256/512 | COMPLETE | — | URI issuer/algorithm/digits/period; RFC 6238 SHA-256/512 vectors |
| 4.10 | Geolocation / ASN enrichment | NOT IMPLEMENTED | S | deliberately omitted (no third-party service, no key) |
| 4.11 | Windows hotfix inventory & full Defender policy | PARTIAL | M | build.UBR + key presence only |
| 4.12 | Cross-platform parity for the Windows-only modules | NOT IMPLEMENTED | L | Linux/macOS builds expose 32 portable modules; 12 Windows modules are cfg-gated |
| 4.13 | Authenticode / code-signing verification | COMPLETE | L | `system.signature` uses WinVerifyTrust plus signer/catalog detail; read-only |
| 4.14 | Remote/agent monitoring | NOT IMPLEMENTED | L | local sampling only |

---

## Phase 5 — Release hardening

| # | item | status | size | notes |
|---|------|--------|------|-------|
| 5.1 | Dependency audit (`cargo audit`) and pinned review | UNKNOWN | S | pins are explicit; audit not run |
| 5.2 | `cargo clippy -D warnings` gate | COMPLETE | — | `cargo clippy --all-targets --offline -- -D warnings` exit 0 |
| 5.3 | `cargo fmt --check` gate | COMPLETE | S | clean check and enforced in CI |
| 5.4 | Installer / portable packaging | PARTIAL | M | `scripts/package.ps1` stages and hashes a portable ZIP with `--portable` data mode; no MSI installer |
| 5.5 | Release signing | PARTIAL | M | packaging script signs and verifies through `signtool` when a certificate thumbprint is supplied; no certificate is bundled, so artifacts are unsigned by default |
| 5.6 | Crash reporting / panic capture | COMPLETE | — | global panic hook appends a bounded, parameter-redacted `crash.log`; per-job isolation remains |
| 5.7 | Accessibility review (contrast, keyboard navigation) | PARTIAL | M | WCAG AA contrast is now enforced by `interface_colors_clear_wcag_aa_for_small_text`; custom nav/list rows show a focus ring and activate on Enter/Space. No screen-reader or full keyboard-traversal automation yet |
| 5.8 | Performance budget for long sessions | PARTIAL | M | repaint/FPS, glyph cache and bounded job history (25–2000, active jobs retained) are handled; no long-run RSS or latency profile was captured |

---

## Phase 6 — Exclusions at the original build

Policy boundary. Attack tooling was removed from the build during the safety
correction; none of it is present, disabled or reachable through the registry.
Packet analysis stays because it is read-only local evidence.

| capability | status | reason |
|------------|--------|--------|
| RATs / C2 / remote control (`DiscordRAT`, `byob`, `PySilon`) | EXCLUDED | malware |
| Credential/token stealing, keylogging, screen capture | EXCLUDED | theft and surveillance |
| DoS / DDoS / botnets (`Anonymous-master`, `files/Ddos`) | EXCLUDED | removed by policy; no flood, stress or botnet primitive exists in the build |
| Phishing, fake payment screens, fraud | EXCLUDED | fraud |
| Ransomware / virus builders, obfuscators | EXCLUDED | malware |
| Hash/zip cracking, breach-data search | EXCLUDED | credential attack; no breach-lookup integration exists |
| Doxing, people search, username enumeration | EXCLUDED | removed by policy; no people-search or profile-enumeration module exists |
| SMS/OTP bombing, platform engagement fraud | EXCLUDED | harassment and fraud |
| Game-client injection / anti-cheat evasion (`lcqt2`) | EXCLUDED | ToS circumvention |
| RDP session hijacking (`sessionsploit`) | EXCLUDED | impersonation |
| Startup persistence, `shutdown -f`, remote shell (`netcat -e`) | EXCLUDED | persistence and remote execution |

Authorization rule that stays: any non-loopback target must be listed in
Settings → Network scope before a socket is opened, and the guard is a safety
rail, not a substitute for written permission.

## Phase 7 — Attack capabilities removed (safety correction)

| # | item | status | evidence |
|---|---|---|---|
| 7.1 | Flood, multi-vector stress and botnet coordination | REMOVED | `modules/dos.rs`, `modules/botnet.rs` and `net/flood.rs` deleted; no registry entry remains |
| 7.2 | Identity dossier and public-profile enumeration | REMOVED | `modules/dox.rs` deleted; no people-search surface remains |
| 7.3 | OathNet API search/lookup/quota | REMOVED | `modules/oathnet.rs` deleted; API-key and service-endpoint settings removed |
| 7.4 | Packet capture analysis | COMPLETE | `network.pcap`; pcap/pcapng parser, live Windows raw socket, bounded protocol/flow/DNS/TLS/HTTP/indicator model |
| 7.5 | Gate | COMPLETE | fmt, clippy `-D warnings`, **188 tests**, `cargo check` all exit 0 |


---

## Recommended execution order

1. **Phase 1.1–1.4** — make the shipped artifact, screenshots, docs and default
   config agree with the code. One short pass, removes every "is this current?"
   doubt.
2. **Phase 1.5** — one scope guard. Safety logic should exist once.
3. **Phase 2.4–2.7** — the identity is the product's signature; the feature is
   there but the render is not yet convincing.
4. **Phase 1.6–1.8** — the three unbounded-growth paths (UI clone, file size, job
   retention). These are the only things likely to degrade a long session.
5. **Phase 3.8–3.9** — history plus a report browser turns a session tool into an
   operations platform.
6. Everything else by demand.

---

# WORKSTATION UPGRADE PLAN (2026-12-02)

This appendix records the delivered plan for the upgrade brief. It supersedes
the ordering advice above; the phase contents above remain valid as sub-tasks,
and §24 of `CURRENT_STATE.md` holds the authoritative final gate.

Status vocabulary: **COMPLETE** (built, compiled, tested, verified by an executed
command), **PARTIAL**, **NOT IMPLEMENTED**, **BROKEN**, **UNKNOWN**.
Every phase must end with: `cargo check --all-targets --offline` = exit 0,
`cargo test --offline` = all green, `--self-test` = all DONE, docs updated.

## Phase 0 — Audit and migration matrix

| item | status | evidence |
|---|---|---|
| full source audit | COMPLETE | `docs/CURRENT_STATE.md` §15 |
| `docs/ARCHITECTURE.md` current + target | COMPLETE | this repository, appendix |
| `docs/SOURCE_MIGRATION_MATRIX.md` | COMPLETE | 46 rows: 32 COMPLETE, 4 PARTIAL, 0 MIGRATION-TARGET, 9 EXCLUDED, 1 catalogue; 0 SOURCE_REQUIRED |
| both supplied sources located and read | COMPLETE | `multitool.bat` 1,047 lines; `cybeross_launcher.py` 758 lines |
| `docs/PROJECT_INVENTORY.md` refreshed | COMPLETE | see §Inventory update |
| baseline build/test | COMPLETE | `cargo check` exit 0; baseline `cargo test` 81 passed, final 188 |

## Phase 1 — Core reliability (safety first, no new UI) *(closed)*

| # | task | status | test |
|---|---|---|---|
| 1.0 | remove the duplicate IPv4-only `net/scan::scope_check`; all enforcement through one service | COMPLETE | `net::scan::scope_check` deleted; scan takes authorized addresses |
| 1.1 | `scope::ScopeService`: IPv4/IPv6 literal + CIDR, hostnames, `*.wildcard` (ports remain bounded by `max_scan_ports`) | COMPLETE | table-driven scope tests incl. IPv4/IPv6 boundaries |
| 1.2 | DNS revalidation: pin resolved addresses per operation, deny on drift | COMPLETE | `dns_rebinding_is_refused_after_pin` |
| 1.3 | record every decision (allow/deny, rule, addresses) in the log bus and a decision ring | COMPLETE | `decisions_are_recorded`; Settings shows recent decisions |
| 1.4 | bounded job history with retention settings | COMPLETE | `history_is_bounded_but_never_drops_active_jobs` |
| 1.5 | engine snapshot cache keyed by a revision counter (stop per-frame cloning) | COMPLETE | `snapshots_are_shared_until_a_revision_changes` |
| 1.6 | file size caps for `analysis.file` and report reads | COMPLETE | `MAX_ANALYSIS_BYTES` = 256 MiB, checked before opening and re-checked on every 64 KiB read; report export only writes. |
| 1.7 | migrate legacy `#8AFF80` accent in `config/default_config.json` | COMPLETE | shipped file now `#A6C8A0`; load-time migration covers `#8AFF80` and `#EFE9DE` |
| 1.8 | rebuild release and regenerate `target/capture` | COMPLETE | release exit 0; `--self-test` 17/17; `--capture` 10/10; evidence in §16.5 of `CURRENT_STATE.md` |

## Phase 2 — Persistence, sessions, evidence *(closed)*

| # | task | status | evidence |
|---|---|---|---|
| 2.1 | `rusqlite` (bundled) + migration harness | COMPLETE | `Store::open`, `PRAGMA user_version`, newer schema refused |
| 2.2 | schema: sessions, operations, findings, evidence, scope_decisions, targets, objectives, reports, notes | COMPLETE | schema v1 + v2 presets; WAL, foreign keys, 5 s busy timeout |
| 2.3 | operation ids as UUIDv7; session binding | COMPLETE | `Job.uid`/`Job.session`; UUIDv7 session id |
| 2.4 | engine persists every transition; history survives restart | COMPLETE | submit/running/done/cancelled/failed hooks; restore up to 100 |
| 2.5 | evidence store: files copied into the data dir, SHA-256, custody metadata | COMPLETE | `evidence::seal_job`, ledger, verify; round-trip test |
| 2.6 | bounded persistence: session and operation retention | COMPLETE | 100 sessions, 2,000 terminal ops per session; retention test |
| 2.7 | session-scoped operation query + in-app history/diff | COMPLETE | `operations_for_session`, Console browser, `core::diff`; 188 tests total |

## Phase 3 — Windows audit depth (from matrix W3, W4, W5, W7, W10)

| # | task | status |
|---|---|---|
| 3.1 | local users + group membership + privilege audit | COMPLETE — `system.accounts`, SID-based group labels |
| 3.2 | USB/device history from `USBSTOR` | COMPLETE — `system.usb_history`, read-only class/instance parsing |
| 3.3 | network configuration snapshot (adapters, routes, DNS servers) | COMPLETE — `system.netconfig`, native adapters + IPv4/IPv6 routes |
| 3.4 | startup/autoruns + scheduled tasks | COMPLETE — expanded autoruns and read-only task XML parsing in `system.services` / `system.tasks` |
| 3.5 | logon failure triage + lockout policy | COMPLETE — `system.events` 4625 triage plus `system.lockout` local policy |
| 3.6 | hardening *advice* only (exact proposed change, no execution) | COMPLETE — `system.hardening`, twelve controls, exact location/value/rationale, nothing applied |

## Phase 4 — Reconnaissance and enumeration

| # | task | matrix row | status |
|---|---|---|---|
| 4.1 | listener inventory with owning PID | W8/N2 | COMPLETE — `network.listeners`, TCP + UDP, IPv4 + IPv6 |
| 4.2 | host discovery inside an authorized CIDR | N5/N6 | COMPLETE — `recon.hosts`, /24-or-narrower, per-address authorization, no ICMP flood |
| 4.3 | multi-target sweep from a scope-checked list | N4 | COMPLETE — `recon.sweep`, explicit list, per-line authorization, bounded TCP connect |
| 4.4 | DNS record set + certificate SAN harvesting | X3 | COMPLETE — A/AAAA/MX/TXT/NS/CNAME/PTR/SOA plus SANs in `web.tls` |
| 4.5 | service banners: FTP greeting (N7), SSH (X1), SMB metadata (X2) | N7/X1/X2 | COMPLETE — `recon.banners`; FTP anonymous login deliberately not attempted |

## Phase 5 — Web security and reporting

| # | task | matrix row | status |
|---|---|---|---|
| 5.1 | same-origin link map with depth/limit caps | B5 | COMPLETE — `web.links` |
| 5.2 | bounded content discovery with a built-in wordlist | B1 | COMPLETE — `web.discovery`, fixed structural list, per-path scope checks |
| 5.3 | composite site report | N11 | COMPLETE — `web.site_report` correlates fingerprint, headers, TLS, documents, links and optional discovery |
| 5.4 | non-destructive vulnerability indicators | B6 | COMPLETE — `web.indicators`, conservative observations only, zero confirmed vulnerabilities claimed |
| 5.5 | HTML + JSON + CSV reports from stored operations | X7 | COMPLETE — Reports area + `reporting::write_report` |

## Phase 6 — Lab Manager

| # | task | status |
|---|---|---|
| 6.1 | lab session model (name, platform, scope targets, notes, status) | COMPLETE — platform and session metadata persist |
| 6.2 | platform presets (HTB / local / custom) seeding the scope rules | COMPLETE — five platform labels and explicit CIDR presets; seeding still requires review/save |
| 6.3 | per-session operation history, evidence and report export | COMPLETE — history and evidence carry the session; reports render the selected operation set |

## Phase 7 — 14-area navigation

| # | task | status |
|---|---|---|
| 7.1 | navigation shell with all 14 areas, no placeholder screens | COMPLETE — vertical rail, all areas routed |
| 7.2 | every area either works or renders an explicit "no capability yet" state | COMPLETE — catalogue pages plus real assessment/evidence/report/lab actions |

## Phase 8 — Learning Center

| # | task | status |
|---|---|---|
| 8.1 | authored content per area: concept, what the controls do, legal limits | COMPLETE — fourteen area guides plus focused module deep links |
| 8.2 | deep links from each module to its learning entry | COMPLETE — Explorer "learn about this module" focuses the Learning Center |

## Phase 9 — Release hardening

| # | task | status |
|---|---|---|
| 9.1 | self-test extended to every new subsystem | COMPLETE — 29 offline / 36 online jobs, incl. reports, audit, recon and live web sections |
| 9.2 | capture harness covering all areas | COMPLETE — 15 screens × 2 sizes × 2 UI modes, 60 frames |
| 9.3 | destructive-configuration design review (W6 write side) — still excluded until approved | COMPLETE — `docs/DESTRUCTIVE_WRITE_REVIEW.md`; write capability remains unapproved |

## Dependency budget for the upgrade

| crate | reason | acceptable |
|---|---|---|
| `rusqlite` (bundled) | SQLite persistence with migrations | yes — one crate, C amalgamation |
| `uuid` (v7) | sortable operation/session ids | yes, or a 16-byte counter+time of our own if the crate is unavailable offline |
| `html-escape` | report rendering | optional — ~40 lines of our own escaping is sufficient, avoid the dependency |
| `webpki-roots` (1.0) | authenticated DNS-over-TLS resolver validation; the inspection-only verifier cannot validate | yes — data-only Mozilla root list, no service |

Everything else is built on what is already vendored: no HTTP client crate, no
async runtime change, no web view, no external binaries.

## Phase 4 follow-up — DNS transport depth (2026-12-03)

| # | task | status |
|---|---|---|
| 4.2a | EDNS(0) on every query | COMPLETE — OPT record, 1232-byte payload, arcount=1; wire test |
| 4.2b | DNS-over-TLS | COMPLETE — resolver port 853, rustls + Mozilla roots, IP SAN checked; online self-test |
| 4.2c | transport control in the UI | COMPLETE — UDP/DoT parameter; DoT labelled authenticated, UDP labelled unencrypted |
| 4.2d | DNS-over-HTTPS | COMPLETE — authenticated POST `/dns-query` on port 443 |

## Phase 10 — Testing and release (2026-12-03)

| # | task | status |
|---|---|---|
| 10.1 | run all tests | COMPLETE — `cargo test --offline --bin LULZ` exit 0, 188 passed / 0 failed / 1 ignored |
| 10.2 | fix regressions | COMPLETE — clippy `-D warnings` exit 0; no outstanding regression |
| 10.3 | verify Windows behaviour | COMPLETE — release `--self-test` 29 offline / 36 online jobs, exit 0 |
| 10.4 | verify persistence | COMPLETE — store migrations, retention and evidence round-trip tests pass; SQLite gate exercised |
| 10.5 | verify cancellation | COMPLETE — `CancelToken`/`ctx.check()` path compiles and online/offline self-tests finish; no hang observed |
| 10.6 | verify scope enforcement | COMPLETE — 13 scope tests (loopback, wildcard, CIDR boundaries, DNS pinning/rebinding); scoped self-test |
| 10.7 | build release executable | COMPLETE — `cargo build --release --offline --bin LULZ` exit 0 |
| 10.8 | update documentation | COMPLETE — `CURRENT_STATE.md`, `ARCHITECTURE.md`, `USER_GUIDE.md`, inventory, migration matrix and README reconciled |

## Final verification (2026-12-03)

Executed from the repository root against the final source:

| command | result |
|---|---|
| `cargo fmt --check` | exit 0 |
| `cargo test --offline --bin LULZ` | exit 0 — **188 passed, 0 failed, 1 ignored** |
| `cargo clippy --offline --bin LULZ -- -D warnings` | exit 0 — no warnings |
| `cargo build --release --offline --bin LULZ` | exit 0 |
| `target\release\LULZ.exe --self-test` | exit 0 — **result: pass**, 29 jobs |
| `target\release\LULZ.exe --self-test --online` | exit 0 — **result: pass**, 36 jobs |
| `target\release\LULZ.exe --capture target\capture-final` | exit 0 — **60 saved, 0 failed** |

All upgrade phases have been executed. The remaining gaps are bounded and
named rather than silently open:

- no supplied Pinterest reference image exists, so mask parity (2.11) is
  **UNKNOWN** and cannot be measured;
- schedules persist durably but fire only while the application runs (3.14);
- the dependency audit (5.1) was **not run** because `cargo-audit` is not
  installed and this machine is offline; pins and the dependency budget were
  reviewed by hand instead;
- accessibility is measured for contrast and implements keyboard actuation,
  but screen-reader and full traversal automation are absent (5.7), and no
  long-run RSS profile was captured (5.8);
- online OCSP/CRL fetching, responder-signature verification, a custom DoH
  URL/proxy, structured vendor maker-note tags and HEIF thumbnails remain out
  of scope;
- the portable ZIP and signing hook are delivered, but the artifact stays
  unsigned until an operator supplies a trusted certificate, and there is no
  MSI installer;
- the 96 px sidebar mini-mask is now centre-cropped, coarsened and dimmed; the
  earlier bright-blob defect is closed, but the render is intentionally an
  ASCII emblem rather than photograph-level fidelity;
- the Windows hardening write path stays unapproved under Phase 9. The
  application advises only.
