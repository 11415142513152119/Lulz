//! Finding comparison between two recorded operations.
//!
//! Findings are matched by label. A label that exists in both runs with a
//! different value or severity is a change; unmatched labels are additions or
//! removals. The comparison never guesses: identical findings are omitted.

use crate::modules::Finding;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    Changed,
}

impl Change {
    pub fn marker(self) -> &'static str {
        match self {
            Change::Added => "+",
            Change::Removed => "-",
            Change::Changed => "~",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Change::Added => "added",
            Change::Removed => "removed",
            Change::Changed => "changed",
        }
    }
}

#[derive(Clone, Debug)]
pub struct FindingDiff {
    pub change: Change,
    pub label: String,
    pub before: String,
    pub after: String,
}

fn describe(finding: &Finding) -> String {
    format!(
        "{} {} · {}",
        finding.severity.label(),
        finding.label,
        finding.value
    )
}

/// Compares two finding sets and returns only the differences.
pub fn findings(before: &[Finding], after: &[Finding]) -> Vec<FindingDiff> {
    let mut used = vec![false; after.len()];
    let mut rows = Vec::new();

    for old in before {
        let counterpart = after
            .iter()
            .enumerate()
            .find(|(index, new)| !used[*index] && new.label == old.label);
        match counterpart {
            Some((index, new)) => {
                used[index] = true;
                if new.value != old.value || new.severity != old.severity {
                    rows.push(FindingDiff {
                        change: Change::Changed,
                        label: old.label.clone(),
                        before: describe(old),
                        after: describe(new),
                    });
                }
            }
            None => rows.push(FindingDiff {
                change: Change::Removed,
                label: old.label.clone(),
                before: describe(old),
                after: String::new(),
            }),
        }
    }

    for (index, new) in after.iter().enumerate() {
        if !used[index] {
            rows.push(FindingDiff {
                change: Change::Added,
                label: new.label.clone(),
                before: String::new(),
                after: describe(new),
            });
        }
    }

    rows.sort_by(|a, b| a.label.cmp(&b.label));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::Severity;

    fn finding(severity: Severity, label: &str, value: &str) -> Finding {
        Finding {
            severity,
            label: label.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn detects_additions_removals_and_changes() {
        let before = vec![
            finding(Severity::Info, "kept", "same"),
            finding(Severity::Warn, "changed", "old"),
            finding(Severity::High, "removed", "gone"),
        ];
        let after = vec![
            finding(Severity::Info, "kept", "same"),
            finding(Severity::High, "changed", "new"),
            finding(Severity::Ok, "added", "fresh"),
        ];
        let rows = findings(&before, &after);
        assert_eq!(rows.len(), 3);
        let markup: Vec<_> = rows.iter().map(|row| row.change.marker()).collect();
        assert_eq!(markup, vec!["+", "~", "-"]);
        assert_eq!(rows[0].label, "added");
        assert_eq!(rows[1].before, "WARN changed · old");
        assert_eq!(rows[1].after, "HIGH changed · new");
        assert_eq!(rows[2].label, "removed");
    }

    #[test]
    fn identical_sets_produce_no_rows() {
        let set = vec![finding(Severity::Info, "one", "a")];
        assert!(findings(&set, &set).is_empty());
        assert!(findings(&[], &[]).is_empty());
    }
}
