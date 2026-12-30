//! Reporting module: exports job results and findings as JSON, CSV, HTML or PDF.

use async_trait::async_trait;
use serde_json::json;

use crate::core::paths::AppPaths;
use crate::core::{Error, Params, Result};
use crate::engine::{Job, ModuleContext};
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::{csv_escape, fmt_bytes, fmt_time_opt, truncate};

static EXPORT_PARAMS: [ParamSpec; 3] = [
    ParamSpec {
        key: "format",
        label: "Format",
        kind: ParamKind::Choice(&["json", "csv", "html", "pdf"]),
        default: "json",
        help: "Serialization format for the export file.",
    },
    ParamSpec {
        key: "scope",
        label: "Scope",
        kind: ParamKind::Choice(&["finished", "all"]),
        default: "finished",
        help: "Export only finished jobs, or every job in this session.",
    },
    ParamSpec {
        key: "name",
        label: "File name",
        kind: ParamKind::Text,
        default: "",
        help: "Optional base name; a timestamped name is used when empty.",
    },
];

static EXPORT_META: ModuleMeta = ModuleMeta {
    id: "reporting.export",
    name: "Report export",
    category: Category::Reporting,
    summary: "Writes job history and findings to the reports directory as JSON, CSV, HTML or PDF.",
    params: &EXPORT_PARAMS,
};

pub struct Export;

#[async_trait]
impl Module for Export {
    fn meta(&self) -> &'static ModuleMeta {
        &EXPORT_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let config = ctx.config();
        let paths = AppPaths::resolve();
        let directory = config.resolved_export_dir(&paths);
        std::fs::create_dir_all(&directory).map_err(|err| {
            Error::other(format!("could not create `{}`: {err}", directory.display()))
        })?;

        let format = params.opt("format").unwrap_or("json").to_ascii_lowercase();
        if !matches!(format.as_str(), "json" | "csv" | "html" | "pdf") {
            return Err(Error::bad(
                "format",
                "format must be `json`, `csv`, `html` or `pdf`",
            ));
        }
        let scope = params
            .opt("scope")
            .unwrap_or("finished")
            .to_ascii_lowercase();

        let jobs: Vec<Job> = ctx
            .jobs()
            .into_iter()
            .filter(|job| match scope.as_str() {
                "all" => true,
                _ => job.status.is_terminal(),
            })
            .collect();
        if jobs.is_empty() {
            return Err(Error::other("no jobs match the selected scope"));
        }

        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        let base = params
            .opt("name")
            .map(sanitize_name)
            .unwrap_or_else(|| format!("lulz-report-{stamp}"));
        let (path, bytes) = write_report(&directory, &base, &format, &jobs)?;

        let mut out = ModuleOutput::new();
        out.push(Finding::info("file", path.display().to_string()));
        out.push(Finding::info("format", format.to_ascii_uppercase()));
        out.push(Finding::info("jobs", jobs.len().to_string()));
        out.push(Finding::info("size", fmt_bytes(bytes as u64)));
        let high = jobs
            .iter()
            .flat_map(|job| job.findings.iter())
            .filter(|finding| finding.severity == crate::modules::Severity::High)
            .count();
        if high > 0 {
            out.push(Finding::warn("high findings", high.to_string()));
        }

        Ok(out.with_data(json!({
            "path": path.display().to_string(),
            "format": format,
            "jobs": jobs.len(),
            "bytes": bytes,
            "high_findings": high,
        })))
    }
}

/// Writes a report to disk and returns its path and byte length.
///
/// Shared by the reporting module and the Reports area so both produce
/// byte-identical output for the same operation set.
pub fn write_report(
    directory: &std::path::Path,
    base: &str,
    format: &str,
    jobs: &[Job],
) -> Result<(std::path::PathBuf, usize)> {
    let path = directory.join(format!("{base}.{format}"));
    let contents: Vec<u8> = match format {
        "csv" => render_csv(jobs).into_bytes(),
        "html" => render_html(jobs).into_bytes(),
        "pdf" => crate::pdf::render_pdf(jobs),
        _ => {
            let rows: Vec<serde_json::Value> = jobs.iter().map(job_to_json).collect();
            serde_json::to_string_pretty(&json!({
                "generated_at": chrono::Local::now().to_rfc3339(),
                "module_count": jobs.len(),
                "jobs": rows,
            }))?
            .into_bytes()
        }
    };
    std::fs::write(&path, &contents)
        .map_err(|err| Error::other(format!("could not write {}: {err}", path.display())))?;
    Ok((path, contents.len()))
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_html(jobs: &[Job]) -> String {
    let mut out = String::from(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>LULZ? operations report</title><style>
body{font:13px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;background:#f7f5f0;color:#17161a;margin:32px;}
h1{font-size:18px;letter-spacing:.08em;text-transform:uppercase;}
.meta{color:#666;font-size:11px;margin-bottom:24px;}
table{border-collapse:collapse;width:100%;margin-bottom:28px;}
th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #ddd;}
th{font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:#555;}
.high{color:#a11;} .warn{color:#864;} .pass{color:#365;} .info{color:#555;}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin-top:28px;}
</style></head><body>"#,
    );
    use std::fmt::Write as _;
    let _ = write!(
        out,
        r#"<h1>LULZ? operations report</h1><div class="meta">generated {} · {} operation(s)</div>"#,
        chrono::Local::now().to_rfc3339(),
        jobs.len()
    );
    out.push_str("<table><thead><tr><th>#</th><th>module</th><th>status</th><th>started</th><th>duration</th><th>findings</th></tr></thead><tbody>");
    for job in jobs {
        let duration = job
            .duration_secs()
            .map(|seconds| format!("{seconds:.2}s"))
            .unwrap_or_else(|| "-".to_string());
        let _ = write!(
            out,
            r#"<tr><td>{}</td><td>{}<br><span class="info">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
            job.id,
            escape_html(&job.module_name),
            escape_html(&job.module_id),
            job.status.label(),
            fmt_time_opt(job.started),
            duration,
            job.findings.len()
        );
    }
    out.push_str("</tbody></table>");
    for job in jobs {
        if job.findings.is_empty() {
            continue;
        }
        let _ = write!(
            out,
            "<h2>#{}. {}</h2><table><thead><tr><th>severity</th><th>label</th><th>value</th></tr></thead><tbody>",
            job.id,
            escape_html(&job.module_name)
        );
        for finding in &job.findings {
            let class = match finding.severity {
                crate::modules::Severity::High => "high",
                crate::modules::Severity::Warn => "warn",
                crate::modules::Severity::Ok => "pass",
                crate::modules::Severity::Info => "info",
            };
            let _ = write!(
                out,
                r#"<tr><td class="{}">{}</td><td>{}</td><td>{}</td></tr>"#,
                class,
                finding.severity.label(),
                escape_html(&finding.label),
                escape_html(&finding.value)
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</body></html>");
    out
}

fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.trim_matches('_').is_empty() {
        "lulz-report".to_string()
    } else {
        truncate(&cleaned, 64)
    }
}

fn job_to_json(job: &Job) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = job
        .findings
        .iter()
        .map(|finding| {
            json!({
                "label": finding.label,
                "value": finding.value,
                "severity": finding.severity.label(),
            })
        })
        .collect();
    json!({
        "id": job.id,
        "module": job.module_id,
        "name": job.module_name,
        "status": job.status.label(),
        "parameters": job.args,
        "submitted": job.submitted.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()),
        "started": fmt_time_opt(job.started),
        "finished": fmt_time_opt(job.finished),
        "duration_seconds": job.duration_secs(),
        "error": job.error,
        "notes": job.notes,
        "findings": findings,
        "data": job.data,
    })
}

fn render_csv(jobs: &[Job]) -> String {
    let mut out = String::from(
        "id,module,name,status,parameters,started,finished,duration_seconds,findings,error\n",
    );
    for job in jobs {
        let findings = job
            .findings
            .iter()
            .map(|finding| {
                format!(
                    "{}={} [{}]",
                    finding.label,
                    finding.value.replace('\n', " "),
                    finding.severity.label()
                )
            })
            .collect::<Vec<_>>()
            .join(" | ");
        let duration = job
            .duration_secs()
            .map(|seconds| format!("{seconds:.3}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            job.id,
            csv_escape(&job.module_id),
            csv_escape(&job.module_name),
            job.status.label(),
            csv_escape(&job.args),
            csv_escape(&fmt_time_opt(job.started)),
            csv_escape(&fmt_time_opt(job.finished)),
            duration,
            csv_escape(&findings),
            csv_escape(job.error.as_deref().unwrap_or("")),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CancelToken, JobStatus};
    use crate::modules::Finding;
    use std::time::SystemTime;

    fn job(id: u64) -> Job {
        Job {
            uid: format!("op-{id}"),
            session: "test-session".to_string(),
            id,
            module_id: "system.info".to_string(),
            module_name: "Host inventory".to_string(),
            args: "no parameters".to_string(),
            params: Params::new(),
            status: JobStatus::Done,
            submitted: SystemTime::UNIX_EPOCH,
            started: Some(SystemTime::UNIX_EPOCH),
            finished: Some(SystemTime::UNIX_EPOCH),
            progress: None,
            findings: vec![Finding::info("host", "desk\"top, lab")],
            notes: Vec::new(),
            error: None,
            data: serde_json::json!({}),
            cancel: CancelToken::new(),
            log_count: 0,
        }
    }

    #[test]
    fn csv_escapes_commas_and_quotes() {
        let csv = render_csv(&[job(1)]);
        assert!(csv.starts_with("id,module,name,"));
        assert!(csv.contains("desk\"\"top, lab"));
        assert!(csv.contains("system.info"));
        assert_eq!(csv.lines().count(), 2);
    }

    #[test]
    fn json_export_has_findings() {
        let value = job_to_json(&job(7));
        assert_eq!(value["id"], 7);
        assert_eq!(value["status"], "DONE");
        assert_eq!(value["findings"][0]["severity"], "INFO");
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("../../etc/passwd"), "______etc_passwd");
        assert_eq!(sanitize_name("ok-name_1"), "ok-name_1");
        assert_eq!(sanitize_name(""), "lulz-report");
    }
}
