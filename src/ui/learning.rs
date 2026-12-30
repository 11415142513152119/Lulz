//! Learning Center: the operator-facing explanation of scope, risk, the
//! operation lifecycle and evidence. Static guidance, no simulated results.

use egui::RichText;

use crate::app::LulzApp;
use crate::ui::areas::page_header;
use crate::ui::theme::Palette;
use crate::ui::widgets;

const SECTIONS: [(&str, &[(&str, &str)]); 5] = [
    (
        "authorization",
        &[
            (
                "scope is the only source of permission",
                "Every outbound request asks the scope service first. If the host is not covered by an exact rule, wildcard or CIDR, the request never leaves the process and a denial is recorded.",
            ),
            (
                "rule grammar",
                "One entry per line: 127.0.0.1, lab.example, *.lab.example or 10.10.10.0/24. Wildcards cover the suffix itself and its subdomains; CIDR host bits are ignored when parsing.",
            ),
            (
                "DNS is revalidated",
                "A hostname is resolved and every returned address must stay inside the rule that matched. If a later answer changes, the pinned addresses are refused rather than silently re-authorized.",
            ),
            (
                "loopback is a policy decision",
                "The loopback toggle governs 127.0.0.1 and ::1. An exact loopback rule does not override a disabled toggle; the toggle is shown in Settings and in the boot summary.",
            ),
        ],
    ),
    (
        "operations",
        &[
            (
                "lifecycle",
                "Queued → Running → Done, Failed or Cancelled. Every transition is persisted with the operation id and lab session id, and the bounded history keeps terminal jobs only when pruning.",
            ),
            (
                "cancellation",
                "Cancelling signals the module through a token. Modules check it between network attempts and long loops; a cancelled operation is recorded as Cancelled, not rewritten as a success.",
            ),
            (
                "findings",
                "INFO describes what was observed, PASS records a check that held, WARN is a condition worth review and HIGH is an actionable, evidence-backed issue. Findings are data, not guesses.",
            ),
        ],
    ),
    (
        "evidence and reports",
        &[
            (
                "sealing",
                "A sealed operation becomes a JSON snapshot with a SHA-256 digest stored in the custody ledger. Verification recomputes the digest; a mismatch is shown as a failure, never hidden.",
            ),
            (
                "reports",
                "JSON, CSV and HTML are produced from the same operation set. HTML is self-contained and contains no scripts, so it can be opened or printed offline.",
            ),
        ],
    ),
    (
        "lab practice",
        &[
            (
                "plan, authorize, act",
                "Record the lab scope in Settings, plan targets in Lab Manager, run only against that scope, then seal evidence and generate the report. Planning a target never grants permission.",
            ),
            (
                "what this build never does",
                "No exploitation, brute force, credential dumping, persistence, evasion, denial of service, remote shells, malware or phishing. The platform stops at observation and analysis.",
            ),
        ],
    ),
    (
        "reading the interface",
        &[
            (
                "chips",
                "Small uppercase labels carry state: PASS, WARN, HIGH, RUNNING, scope decisions and network reachability. Colour is a signal, the word is the fact.",
            ),
            (
                "module explorer",
                "Each module shows its id, parameters and last runs. Open the form, fill the parameters it declares and submit; the result appears in Operations Console and is persisted.",
            ),
        ],
    ),
];

/// One page of authored guidance for each of the fourteen working areas.
const AREA_GUIDES: [(&str, &[(&str, &str)]); 14] = [
    (
        "dashboard",
        &[
            (
                "concept",
                "The dashboard is a state mirror: job counts, scope decisions inside the current history, recurring runs and the latest findings. It is not a score, a leaderboard or a claim that a target is secure.",
            ),
            (
                "what the controls do",
                "Cards are read-only projections of engine state. Selecting a finding opens its operation; the recurring-runs card can pause or remove schedules without changing scope.",
            ),
            (
                "legal limit",
                "A dashboard value inherits the authorization of the operation that produced it. Viewing a stored result does not authorize a new request against the same host.",
            ),
        ],
    ),
    (
        "lab manager",
        &[
            (
                "concept",
                "A lab session is a named workspace for one engagement: planned targets, objectives, operations and evidence references. It is bookkeeping, never a permission grant.",
            ),
            (
                "what the controls do",
                "Session creation, target planning, objective status, platform labels and scope drafting are metadata writes to the local SQLite store. Seeding a platform preset appends explicit CIDRs to Settings and still requires a save.",
            ),
            (
                "legal limit",
                "Only start a session for a system you own or are engaged to test. A planned host is not authorized until a Settings scope rule covers it and the scope decision says allowed.",
            ),
        ],
    ),
    (
        "reconnaissance",
        &[
            (
                "concept",
                "Reconnaissance maps what is advertised: DNS records, routes, reachable TCP ports, protocol banners and host reachability. It answers 'what is there', not 'what can be broken'.",
            ),
            (
                "what the controls do",
                "Each network module checks scope before every socket, enforces port, host and timeout budgets, and cancels cooperatively. Banner parsing reads greetings and key exchange offers without authenticating.",
            ),
            (
                "legal limit",
                "Ports and banners can be logged as intrusion attempts by third parties. Keep every address inside the written engagement scope and never sweep public ranges opportunistically.",
            ),
        ],
    ),
    (
        "enumeration",
        &[
            (
                "concept",
                "Enumeration collects structured facts about an authorized service: shares, SMB signing, SSH algorithms, certificates and published site paths. The output is evidence with source and timestamp.",
            ),
            (
                "what the controls do",
                "Modules use bounded read-only exchanges and refuse credential submission. A warning means the observed configuration deserves review, not that an exploit is confirmed.",
            ),
            (
                "legal limit",
                "Do not use enumeration modules against shared or production infrastructure without explicit written permission. Rate and volume remain your responsibility even inside scope.",
            ),
        ],
    ),
    (
        "vulnerability assessment",
        &[
            (
                "concept",
                "Assessment correlates observations into risk indicators. It is deliberately conservative: a missing header or an old version is an indicator, never proof of exploitability.",
            ),
            (
                "what the controls do",
                "Rows link to the operation that produced the evidence and to the relevant module. The view never launches an exploit, validates a CVE or changes a target.",
            ),
            (
                "legal limit",
                "An indicator is not permission to test the suspected issue. Exploit validation requires separate authorization, a change window and a documented rollback plan.",
            ),
        ],
    ),
    (
        "web security",
        &[
            (
                "concept",
                "Web modules grade transport, security headers, CSP semantics, TLS certificates, published documents, same-origin links and a fixed structural wordlist.",
            ),
            (
                "what the controls do",
                "Every redirect hop and every discovery path is re-authorized. Bodies are bounded, never stored wholesale, and no form is submitted or credential used.",
            ),
            (
                "legal limit",
                "Only test web properties you own or are engaged to assess. Content discovery can resemble fuzzing to a defender; keep the fixed list and small budget.",
            ),
        ],
    ),
    (
        "windows audit",
        &[
            (
                "concept",
                "Windows audit modules read local configuration that affects exposure: services, autoruns, scheduled tasks, accounts and lockout policy, Defender and firewall posture, hotfix inventory, signatures and event-log triage.",
            ),
            (
                "what the controls do",
                "Everything is read-only through native APIs. Hardening advice names the exact registry value and proposed setting but never applies it.",
            ),
            (
                "legal limit",
                "Run host audits only on machines you administer or are explicitly authorized to examine. Do not export another person's account or log data.",
            ),
        ],
    ),
    (
        "local analysis",
        &[
            (
                "concept",
                "Local analysis parses files the operator supplies: text logs, binaries, entropy, embedded strings, identifiers, EXIF metadata and secret-like patterns.",
            ),
            (
                "what the controls do",
                "Reading is size-bounded and cancellable. Findings distinguish observation from inference, and secret material is redacted in the default output.",
            ),
            (
                "legal limit",
                "You must have the right to inspect the file. Do not submit private or regulated data to any remote service; these modules are local unless explicitly labelled online.",
            ),
        ],
    ),
    (
        "module explorer",
        &[
            (
                "concept",
                "The explorer is the catalogue of registered modules and their exact parameter contract. Opening a module never runs it.",
            ),
            (
                "what the controls do",
                "The form renders the declared parameter kinds and defaults. Submit queues a job through the engine, which enforces scope, concurrency and cancellation.",
            ),
            (
                "legal limit",
                "Defaults are examples, not targets. Replace them with an in-scope lab address and review the parameter meaning before submitting.",
            ),
        ],
    ),
    (
        "operations console",
        &[
            (
                "concept",
                "The console is the live record of queued, running, successful, failed and cancelled operations with their module parameters and findings.",
            ),
            (
                "what the controls do",
                "Cancel signals a cooperative token; the final status is recorded as cancelled. History is bounded, but active jobs and newly terminal evidence are retained.",
            ),
            (
                "legal limit",
                "Cancellation is not instant and cannot undo a request already on the wire. Keep volumes small so stopping remains meaningful.",
            ),
        ],
    ),
    (
        "evidence manager",
        &[
            (
                "concept",
                "A sealed operation becomes a JSON snapshot whose SHA-256 digest is recorded in the local custody ledger.",
            ),
            (
                "what the controls do",
                "Seal captures the operation as it exists. Verify recomputes the digest and reports any mismatch instead of hiding it; nothing is uploaded.",
            ),
            (
                "legal limit",
                "Evidence may contain sensitive host data. Store it under your organization's retention and access rules, and never publish a sealed report without review.",
            ),
        ],
    ),
    (
        "reports",
        &[
            (
                "concept",
                "Reports render the same authorized operation set as JSON, CSV, HTML or PDF. The PDF writer is dependency-free and produces a printable summary.",
            ),
            (
                "what the controls do",
                "Scope and series filters select operations first. Export writes only local files, validates the output directory and sanitizes the requested name.",
            ),
            (
                "legal limit",
                "A report can expose target details and findings. Treat it as client-confidential material and do not distribute it outside the engagement.",
            ),
        ],
    ),
    (
        "settings",
        &[
            (
                "concept",
                "Settings stores the scope rules, loopback toggle, resolver, timeouts, job and history budgets, and export directory.",
            ),
            (
                "what the controls do",
                "Saving validates every rule, rewrites the normalized scope, and persists the configuration. Invalid rules are shown and refuse to activate.",
            ),
            (
                "legal limit",
                "Scope is a technical guardrail, not a substitute for written authorization. Never add a range you are not contracted to test.",
            ),
        ],
    ),
    (
        "learning center",
        &[
            (
                "concept",
                "This area explains the rules and semantics of the workstation. It contains authored guidance, not simulated findings.",
            ),
            (
                "what the controls do",
                "Module deep links jump to the real form; area guides summarize what each page does and where its data comes from.",
            ),
            (
                "legal limit",
                "Guidance is general. Your engagement letter, local law and organizational policy decide what you may actually do.",
            ),
        ],
    ),
];

#[derive(Default)]
pub struct LearningState {
    /// Module selected through an Explorer "learn" deep link.
    pub focus: Option<String>,
}

impl LearningState {
    pub fn new() -> Self {
        Self::default()
    }
}

pub fn show(app: &mut LulzApp, ui: &mut egui::Ui, palette: &Palette) {
    page_header(
        ui,
        palette,
        "Learning Center",
        "The rules of this workstation in one place: authorization, operation semantics, evidence and authorized lab practice.",
    );
    let focus = app.learning.focus.clone();
    if let Some(module_id) = focus.as_ref() {
        if let Some(module) = app.engine.module(module_id) {
            let meta = module.meta();
            widgets::card(ui, palette, "module focus", |ui| {
                widgets::kv(ui, palette, "module", meta.name);
                widgets::kv(ui, palette, "id", meta.id);
                ui.add(
                    egui::Label::new(
                        RichText::new(meta.summary)
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                    )
                    .wrap(),
                );
                if widgets::button(ui, "open in module explorer", palette.accent) {
                    app.explorer.selected = Some(meta.id);
                    app.screen = crate::app::Screen::Modules;
                }
            });
        }
    }

    for (area, rows) in AREA_GUIDES {
        widgets::card(ui, palette, area, |ui| {
            for (title, body) in rows {
                ui.label(
                    RichText::new(format!("· {title}"))
                        .size(10.5)
                        .color(palette.text)
                        .monospace(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(*body)
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
            }
        });
    }

    for (section, rows) in SECTIONS {
        widgets::card(ui, palette, section, |ui| {
            for (title, body) in rows {
                ui.label(
                    RichText::new(format!("· {title}"))
                        .size(10.5)
                        .color(palette.text)
                        .monospace(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(*body)
                            .size(10.0)
                            .color(palette.dim)
                            .monospace(),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
            }
        });
    }

    widgets::card(ui, palette, "module field guide", |ui| {
        ui.add(
            egui::Label::new(
                RichText::new("Every registered module, grouped by its declared category. Open one to continue with its exact parameter contract.")
                    .size(10.0)
                    .color(palette.dim)
                    .monospace(),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        let modules = app.engine.modules().to_vec();
        let mut chosen: Option<&'static str> = None;
        for category in [
            crate::modules::Category::System,
            crate::modules::Category::Network,
            crate::modules::Category::WebSecurity,
            crate::modules::Category::Analysis,
            crate::modules::Category::Cryptography,
            crate::modules::Category::Monitoring,
            crate::modules::Category::Reporting,
        ] {
            let group: Vec<_> = modules
                .iter()
                .filter(|module| module.meta().category == category)
                .collect();
            if group.is_empty() {
                continue;
            }
            ui.add_space(3.0);
            ui.label(
                RichText::new(format!("{} · {} module(s)", category.label(), group.len()))
                    .size(9.5)
                    .color(palette.accent)
                    .monospace(),
            );
            for module in group {
                let meta = module.meta();
                ui.horizontal(|ui| {
                    if widgets::button(ui, "open", palette.dim) {
                        chosen = Some(meta.id);
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{}  ·  {}", meta.name, meta.id))
                                .size(9.5)
                                .color(palette.text)
                                .monospace(),
                        )
                        .truncate(),
                    )
                    .on_hover_text(meta.summary);
                });
            }
        }
        if let Some(id) = chosen {
            app.explorer.selected = Some(id);
            app.screen = crate::app::Screen::Modules;
        }
    });
}
