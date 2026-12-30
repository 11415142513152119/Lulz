# ARCHITECTURE

## Layering

```
main.rs            CLI flags, logging, runtime creation, eframe entry
app.rs             application state, frame loop, screen switching
ui/                shell, 14 workspace areas, module forms, console (egui)
animation/mask.rs  procedural ASCII identity carrier
engine/            module registry, job scheduling, cancellation, progress,
                   persistence hooks, session binding
store/mod.rs           SQLite schema, migrations, operations, findings, sessions,
                   targets, objectives, scope decisions, evidence, reports, presets
evidence.rs        evidence snapshots and SHA-256 custody records
modules/ 45 native modules across category files + focused recon/audit files
net/               DNS wire client, TCP probe/scan, TLS inspect, HTTP client
core/              config, paths, params, logging bus, probe, sampler, scope, finding diff
utils.rs           formatting, parsing, entropy, CSV/ASCII helpers
```

`ui` depends on `engine` and `modules` types; `modules` depend on `engine::ModuleContext`,
`core` and `net`; `net` depends only on `core` and `utils`. No cycles beyond the
`Module` trait living in `modules` and being referenced by the engine, which is
intentional: the engine knows nothing about any concrete module.

## Engine

```rust
Engine::submit(module, params) -> JobId      // returns immediately
```

1. A `Job` is recorded as `Queued` with a fresh `CancelToken`.
2. `tokio::spawn` runs `run_job`, which acquires a permit from a `Semaphore`
   sized by `AppConfig::max_concurrent_jobs` (the semaphore is replaced when the
   setting changes).
3. The job flips to `Running`; a `ModuleContext` is handed to the module with a
   `Weak<Engine>` (no reference cycle) for logging and progress.
4. On completion the findings/notes/JSON are stored, or the job is marked
   `Failed` with the error message, or `Cancelled` when the token was set.
5. Every state change triggers `request_repaint()` through a stored callback.

`Drop for Engine` cancels outstanding jobs so process exit does not block on
cooperative work.

### Cancellation

`CancelToken` is an `Arc<AtomicBool>`. Modules call `ctx.check()?` at loop
boundaries and inside per-item loops; long loops (scanner, sampler, file hashing,
log reader) check every iteration, so cancellation is observed within
milliseconds. The scanner also aborts its `JoinSet` when the token trips.

### Failure isolation

Each job is an independent task. A module returning `Err` marks only that job
`Failed`; the engine, other jobs and the UI continue. Panics inside a module task
are caught by tokio's join handling and cannot take down the frame loop.

### Log bus

`core::logbus::LogBus` is a mutex-guarded bounded `Vec<LogEntry>` (capacity from
settings). The engine writes lifecycle events (`queued/running/completed/failed/
cancelled`), modules write their own lines with a `module #id` source, and the
Operations Console filters by level and text. It also pages persisted operations and compares findings by label. There is no unbounded growth and no
per-frame allocation of the whole history beyond a snapshot copy.

## Network layer

- `net/dns.rs` builds DNS queries and parses responses itself, including
  compression-pointer decompression, MX/TXT/NS/CNAME/PTR/SOA RDATA, truncated
  answers (TCP fallback) and rcodes. Every query carries an EDNS(0) OPT record
  with a 1232-byte payload. Optional DoT (port 853) and DoH (authenticated
  `POST /dns-query` on port 443) paths use an **authenticated** rustls
  configuration with bundled Mozilla roots and check the resolver certificate
  and IP SAN; they deliberately do not reuse the inspection-only verifier. A
  random transaction id is verified. A manually supplied resolver is passed
  through `ctx.authorize` before any socket opens;
  the host's own system resolver is treated as configured infrastructure.
- `net/scan.rs` enforces scope *before* opening a socket, expands port ranges
  against the configured budget, caps concurrency, paces connects by 2 ms, reads a
  short banner and returns only open ports.
- `net/tls.rs` performs a rustls handshake with a documented inspection-only
  verifier. It captures the chain even when the handshake client would reject it,
  but independently validates the same chain against the bundled Mozilla roots
  with `WebPkiServerVerifier` and records the result. It parses certificates with
  `x509-parser` for subject/issuer/validity/SANs/fingerprint and exposes advertised
  OCSP and CRL URLs plus the outer status of a stapled OCSP response; it does not
  fetch OCSP/CRL or verify the responder signature.
- `net/http.rs` sends bounded HTTP requests with `Connection: close`, no
  credentials and no cookies. The header audit sends exactly one `GET` and does
  not follow redirects; the generic `request` path adds methods, request headers,
  bodies and chunked decoding for the authorized web modules, always with the
  inspection-only TLS verifier.
- `net/pcap.rs` reads pcap and pcapng (both byte orders, microsecond/nanosecond
  timestamps, IDB/EPB/SPB blocks), decodes Ethernet/VLAN, Linux cooked, raw IP,
  IPv4/IPv6 with extension headers, ARP, TCP/UDP/ICMP, DNS, TLS ClientHello SNI
  and cleartext HTTP, and aggregates bounded flows/endpoints/ports. Live capture
  uses the Windows raw socket `SIO_RCVALL` path.

All four are blocking where appropriate and are executed on
`tokio::task::spawn_blocking` so the UI never stalls.

## UI

`eframe` + `egui` only: no HTML, no JavaScript, no embedded browser.

- Every frame: read `time`, clamp `dt`, compute focus/minimised state, apply the
  palette only when the accent or motion setting changed, advance animation,
  sample OS counters at most every 500 ms, then draw.
- Layout: fixed top status bar, 190 px navigation panel listing all fourteen
  workspace areas, scrollable central screen, optional bottom toast. Cards are
  bordered frames with a caption. The rail replaces the old four-tab top row.
- Repaint cadence follows `animation_fps` (8–60) and drops to 750 ms when the
  window is unfocused, minimised or reduced motion is on, so a hidden window does
  no meaningful work.

## Animation

`animation::mask` builds the silhouette from `half_width(v)` and `mask_field(u,v)`
(eye sockets, rims, brow arcs, moustache curls, nose, mouth), samples it once
into a character grid when the target height changes, then:

- rebuilds the glyph galley at most 12 times per second (bucket), not per frame;
- paints a soft glow behind the main glyphs (skipped when motion is reduced);
- paints a moving scanline band and rule each frame (cheap line/rect draws);
- overlays deterministic CRT noise, scaling with the drawn area and capped;
- occasionally draws a clipped horizontal glitch band by re-painting the same
  galley offset inside a clip rect;
- uses `hash_rand`/`hash_str` so variation is deterministic and allocation-light.

The renderer keeps two instances (dashboard/startup and the sidebar mini card) so
different sizes never thrash the layout cache.

## Storage

- `AppPaths` resolves `LULZ_DATA_DIR`, then `%APPDATA%\LULZ` (Windows) or
  `$XDG_CONFIG_HOME/LULZ` / `~/.config/LULZ`, then `./.lulz`.
- Config is JSON, `serde(default)` tolerant, clamped on load with a human note.
  It is the only human-edited state file.
- `lulz.db` (SQLite, WAL) holds sessions, operations, findings, targets,
  objectives, scope decisions, evidence, report and preset records.
- Reports are written by the reporting module or the Reports area; filenames are
  sanitised and timestamped. Evidence snapshots live under `evidence/`.
- Nothing is written outside those directories.

## Persistence and evidence

`Store` owns one SQLite connection behind a mutex; writes are short and the
engine is the only writer. Schema migrations are entries in a versioned array and
`PRAGMA user_version` records the applied level. A database from a newer build is
refused rather than modified. Foreign keys cascade sessions into operations,
targets and objectives, and operations into findings; evidence and report rows
survive with a null session so custody records are not silently lost.

The engine never writes uncommitted data into the UI: it updates the in-memory
job, then persists the transition. A store error is logged and does not change
the operation verdict. At startup only the newest `min(job_history, 100)`
operations are restored, so a large database cannot make the UI sluggish.

Retention is independent of the UI budget: the newest 100 sessions and at most
2,000 terminal operations per session are kept. Active operations are never
deleted. Every `Job` has a UUIDv7 durable id and a session id; the short numeric
id is display-only. Each live `Job` also retains its exact `Params` for repeat; restored operations carry an empty map.

Evidence sealing serialises the finished operation to a script-free JSON file,
hashes the exact bytes with SHA-256, writes the file once, then records the path,
digest, size, source and capture time in the ledger. Verification re-hashes the
file; a mismatch is a visible custody failure, never auto-repaired.

## Error handling

`core::Error` is a single `thiserror` enum: I/O, JSON, bad parameter (with the
parameter name), scope violation, cancellation, network, TLS, DNS, crypto and
generic. Modules return `Result<ModuleOutput>`; the engine converts failures into
job state plus a log line. User-facing validation happens in the explorer form
(numbers must parse) and settings (accent must be `#RRGGBB`).

## Scope enforcement (implemented, Phase 1)

`core/scope.rs` is the only authorization point for outbound work. A rule is an
exact host, a `*.suffix` wildcard, an IPv4/IPv6 literal or an IPv4/IPv6 CIDR.
`authorize` resolves a name once, refuses special-use addresses, applies the
loopback policy, pins the answer set per host and denies when a later lookup
returns a different set. `authorize_name` exists only for DNS-record queries
that do not need an address. Every decision — allow or deny — is mirrored to the
log bus under `scope`, kept in a 256-entry UI ring and appended to the
`scope_decisions` table; Settings shows the active
rule count and the four most recent decisions with reason and addresses.

`net::scan`, `net::http::request_pinned` and `net::tls::inspect_host_pinned`
accept only addresses the service returned and never resolve a name themselves.
Saving settings calls `ScopeService::reconfigure`, which keeps the existing pins,
so a settings save cannot clear a rebinding denial.

## Testing

- 188 unit tests cover the DNS wire format (query encoding, EDNS(0), compression, A/rcode, DoH body decoding
  parsing), SHA-256 and RFC 4231 HMAC vectors, base64/hex/URL codecs, port-spec
  parsing, scope enforcement (loopback, wildcard, IPv4/IPv6 CIDR boundaries, DNS
  pinning and rebinding refusal, decision recording), JWT HMAC/RSA vectors and
 EXIF container discovery, engine history bounding and
  snapshot reuse, mask geometry, sparkline/bar helpers, CSV escaping, log
  normalization, entropy, config clamping, schema migration refusal, retention
  evidence round-tripping, label-matched finding comparison, JSON parameter
round-tripping, preset upsert/delete, credential redaction, version-1 to version-2 migration, scheduled-task XML, hardening rule classification, banner parsing and host-discovery bounds.
- `--self-test` drives the real engine headlessly: 29 offline jobs (36 with
  `--online`), then asserts the SHA-256 test vector, ELF detection, log level
  counts, JSON and PDF exports, host-audit completion and live HTTP sections.
  Modules that need an operator file or a running lab target are covered by unit
  tests rather than the fixed self-test.
- `--capture DIR` renders the real application off-screen to PNG at two sizes for
  all fifteen screens in both UI modes (60 frames) for visual review.

## Identity texture layer

`src/animation/texture.rs` owns the optional photographic base layer:

- candidates are resolved from the configured path, `LULZ_MASK_TEXTURE`, the
  executable directory, the working directory, then an embedded copy;
- the chosen file is decoded from its **bytes** (`image::load_from_memory`), so the
  container format is sniffed rather than trusted from the extension;
- the image is centre-cropped to a square and luminance is resampled to a 96x96 grid and sampled bilinearly by the glyph
  builder, so the ASCII ramp follows the artwork;
- a downscaled copy is uploaded as an egui texture and drawn at low alpha behind
  the glyphs;
- any failure leaves the procedural field in charge and is reported in the UI.

`MaskRenderer::draw` receives the texture as an optional borrow, so the renderer
never owns GPU state it does not need and the texture generation counter keys the
glyph-grid cache.

## Layout capture harness

`src/capture.rs` drives the real application through a deterministic state
machine: set the target screen, resize the viewport, settle for a few frames,
request `ViewportCommand::Screenshot`, save the returned `ColorImage` as PNG, then
advance. It covers all fifteen screens at 1080x680 and 1360x860 in both UI modes (60 frames) and exits with a
summary. This keeps visual review reproducible instead of manual.

## Windows host audit

Several modules talk to Windows directly, without spawning a single process:

- `system.services` and `system.posture` use `winreg` to read
  `HKLM\SYSTEM\CurrentControlSet\Services`, the Run keys, both Startup folders and
  the posture switches. Registry strings are decoded from raw bytes so
  `REG_EXPAND_SZ` values expand correctly.
- `system.events` declares `wevtapi` externs itself: `EvtQuery` with an XPath that
  filters `Level=1 or Level=2` inside a `timediff` window, `EvtNext` in batches of
  eight, `EvtRender` to XML, then a small tag reader for provider, event ID, level,
  record ID and timestamp. The XML arrives as UTF-16LE and is decoded as such.
- `network.route` links `iphlpapi` directly: `IcmpCreateFile` / `IcmpSendEcho` with
  an `IP_OPTION_INFORMATION` TTL, reading `ICMP_ECHO_REPLY` out of the reply buffer
  and converting `IPAddr` (network byte order) back to an `Ipv4Addr`.
- `system.accounts` declares `NetUserEnum` / `NetUserGetLocalGroups`
  (`netapi32`) and `LookupAccountNameW` / `ConvertSidToStringSidW` (`advapi32`)
  to enumerate local accounts and resolve group SIDs without localized names.
- `system.usb_history` uses `winreg` to read the `USBSTOR` enumeration and parses
  class/instance keys into vendor, product, revision and serial fields.
- `network.listeners` walks `GetExtendedTcpTable` / `GetExtendedUdpTable`
  (`iphlpapi`) for IPv4 and IPv6, converting network-order addresses and ports
  and mapping owning PIDs through `sysinfo`.
- `system.lockout` reads `NetUserModalsGet` (`netapi32`) for the local lockout
  threshold, duration and observation window without touching account data.
- `system.tasks` walks `%SystemRoot%\System32\Tasks` read-only, parses task XML
  with a small attribute-aware reader and flags hidden/elevated or user-writable
  actions without starting or changing a task.
- `system.hardening` reads twelve fixed registry controls and returns the exact
  location, current value, expected value and rationale. It never writes.
- `recon.banners` performs bounded FTP greeting, SSH version/KEXINIT and SMB2
  NEGOTIATE exchanges only; it sends no credentials and opens no session.
- `system.netconfig` combines `GetAdaptersAddresses` with
  `GetIpForwardTable2` (`iphlpapi`) for adapter/DNS configuration and IPv4/IPv6
  routes, joining both sides by interface index.

Declaring these externs locally keeps the dependency graph small (one new crate,
`winreg`) and makes the ABI explicit. `#[cfg(windows)]` gates the module and its
registration, so other targets still build.

## Roadmap appendix — upgrade architecture

This records the upgrade layout as delivered and the parts still scheduled.
Sections are marked with their roadmap phase; a phase marked COMPLETE in
`IMPLEMENTATION_ROADMAP.md` is the authority for what exists.

### Layering after the upgrade

```
main.rs          CLI flags, logging, runtime, eframe entry
app.rs           application state, frame loop, area switching
ui/              shell + 14 areas (egui); reads engine snapshots
animation/       procedural ASCII identity carrier
engine/          operation scheduling, cancellation, progress, bounded
                 history, persistence hooks, session binding        (P1/P2)
store/mod.rs         SQLite: schema, migrations, operations, findings,
                 sessions, targets, objectives, decisions, evidence,
                 reports                                           (P2)
evidence.rs      evidence sealing, SHA-256, custody records          (P2)
modules/         module descriptors + one file per category
net/             DNS/TCP/TLS/HTTP primitives (scope-blind by design)
core/            config, paths, params, logbus, probe, sampler,
                 scope service                                       (P1)
reporting        module + Reports area renderers                      (P2)
learning content static sections in ui/learning.rs                   (P2)
```

Dependency rule: `net` is scope-blind and never called directly by a module;
modules receive a `ScopeGuard` from the engine and every outbound operation goes
through `ScopeService::authorize` → `net`. The contract is reviewed per module;
network-facing modules call `ctx.authorize` before creating sockets.

### Scope service (P1)

```rust
pub enum Decision { Allowed { .. }, Denied { reason: String } }
pub struct ScopeService { rules: Vec<Rule>, pins: DnsCache, log: Arc<LogBus> }
impl ScopeService {
    pub fn authorize(&self, host: &str) -> Result<Authorization>;
    pub fn authorize_name(&self, host: &str) -> Result<Authorization>;
}
```

Rules: exact host, `*.suffix`, IPv4/IPv6 literal and IPv4/IPv6 CIDR. Port
volume is bounded by the scan budget rather than per-port rules. Every call
returns a `Decision`, writes a `scope` log line and appends a persisted
`scope_decisions` row with host, rule, resolved addresses and outcome, so the
reasoning is auditable after the fact. A hostname that resolves outside its pinned address set
is denied (DNS rebinding protection). There is no `force`, `unsafe` or
`allow_all` path.

### Operation and session model (P2)

```rust
pub struct Operation {
    pub id: OperationId,          // UUIDv7: sortable, collision-safe
    pub session: Option<LabSessionId>,
    pub module: &'static str,
    pub target: Option<Target>,
    pub status: OpStatus,         // Queued|Running|Completed|Failed|Cancelled
    pub started: SystemTime, pub finished: Option<SystemTime>,
    pub progress: Option<(u64, u64)>,
    pub findings: Vec<Finding>,   // persisted, not frame-cloned
    pub evidence: Vec<EvidenceId>,
}
```

History is bounded by a configurable retention (N operations / N days); pruning
runs on start and after each completion. The UI reads an immutable
`EngineSnapshot { revision, rows: Vec<OpRow> }` rebuilt only when the engine's
revision counter moves, so no frame clones findings or JSON.

### Storage (P2)

`rusqlite` with the bundled SQLite, WAL, `foreign_keys=ON`, `busy_timeout=5000`.
Migrations are ordered, embedded `&'static str` scripts tracked by
`PRAGMA user_version`; startup applies pending scripts and refuses a database
newer than the binary. Tables: `sessions`, `targets`, `objectives`,
`operations`, `findings`, `scope_decisions`, `evidence`, `reports`, `notes`.
JSON columns hold module-specific payloads; queryable columns are promoted to
real columns. Retention is 100 sessions and 2,000 terminal operations per
session.

### Reports (P5)

The reporting module renders the selected operations through one `Job` model to
JSON, CSV, self-contained HTML (inline CSS, no scripts) or a dependency-free PDF.
Reports carry the generation time, operation count, status, parameters, notes,
findings and structured data. Scope decisions and evidence custody remain in
their own SQLite tables rather than being embedded in the report.