//! Evidence capture and custody: one file per sealed operation, a SHA-256
//! digest recorded at capture time, and a verifier that recomputes it.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::core::{Error, Result};
use crate::engine::Job;
use crate::store::{now, EvidenceRecord};

/// Serializes a finished operation, writes it under the data directory and
/// returns the custody record together with the file path.
pub fn seal_job(root: &Path, session: &str, job: &Job) -> Result<(EvidenceRecord, PathBuf)> {
    let directory = root.join("evidence");
    std::fs::create_dir_all(&directory)
        .map_err(|err| Error::other(format!("could not create {}: {err}", directory.display())))?;
    let id = uuid::Uuid::now_v7().to_string();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let short = id.get(..8).unwrap_or("00000000");
    let path = directory.join(format!("{stamp}-{}-{short}.json", sanitize(&job.module_id)));
    let findings: Vec<serde_json::Value> = job
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "severity": finding.severity.label(),
                "label": finding.label,
                "value": finding.value,
            })
        })
        .collect();
    let payload = serde_json::json!({
        "operation_id": job.uid,
        "session": job.session,
        "module_id": job.module_id,
        "module_name": job.module_name,
        "parameters": job.args,
        "status": job.status.label(),
        "submitted": job.submitted.duration_since(std::time::UNIX_EPOCH).ok().map(|value| value.as_secs()),
        "started": job.started.map(|value| value.duration_since(std::time::UNIX_EPOCH).ok().map(|v| v.as_secs())),
        "finished": job.finished.map(|value| value.duration_since(std::time::UNIX_EPOCH).ok().map(|v| v.as_secs())),
        "error": job.error,
        "notes": job.notes,
        "findings": findings,
        "data": job.data,
        "sealed_at": now(),
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| Error::other(format!("could not serialize evidence: {err}")))?;
    std::fs::write(&path, &bytes)
        .map_err(|err| Error::other(format!("could not write {}: {err}", path.display())))?;
    let record = EvidenceRecord {
        id,
        session_id: Some(session.to_string()),
        operation_id: Some(job.uid.clone()),
        path: path.display().to_string(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        size: bytes.len() as u64,
        media_type: "application/json".to_string(),
        source: format!("operation #{}", job.id),
        note: job.module_name.clone(),
        captured_at: now(),
    };
    Ok((record, path))
}

/// Recomputes the digest of a stored evidence file.
pub fn digest(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)
        .map_err(|err| Error::other(format!("could not read {}: {err}", path.display())))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn sanitize(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "operation".to_string()
    } else {
        cleaned.chars().take(40).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CancelToken, JobStatus};

    #[test]
    fn sealed_evidence_round_trips_and_verifies() {
        let root = std::env::temp_dir().join(format!("lulz-evidence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let job = Job {
            uid: "op-1".to_string(),
            session: "session-1".to_string(),
            id: 1,
            module_id: "system.info".to_string(),
            module_name: "System info".to_string(),
            args: "none".to_string(),
            params: crate::core::Params::new(),
            status: JobStatus::Done,
            submitted: std::time::SystemTime::now(),
            started: None,
            finished: None,
            progress: None,
            findings: vec![crate::modules::Finding::high("port", "445")],
            notes: Vec::new(),
            error: None,
            data: serde_json::json!({"ok": true}),
            cancel: CancelToken::new(),
            log_count: 0,
        };
        let (record, path) = seal_job(&root, "session-1", &job).expect("seal");
        assert_eq!(record.operation_id.as_deref(), Some("op-1"));
        assert_eq!(
            record.size,
            std::fs::metadata(&path).expect("metadata").len()
        );
        assert_eq!(digest(&path).expect("digest"), record.sha256);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"operation_id\": \"op-1\""));
        assert!(text.contains("port"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
