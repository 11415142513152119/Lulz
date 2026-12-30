# Destructive-configuration design review (roadmap 9.3)

Status: **REVIEW COMPLETE — WRITE CAPABILITY NOT APPROVED**
Date: 2026-12-03
Scope: any future module that would change host configuration, rather than
observe it.

## Decision

LULZ? remains read-only. No registry, service, scheduled-task, firewall,
account, certificate-store or file-permission write is implemented in this
build. system.hardening reports the exact registry location, current value,
expected value and rationale for twelve controls, and explicitly states that
nothing was applied. This review records what would have to be true before a
write path could even be proposed; it is not an implementation plan and grants
no authority.

## Why this is not a small feature

An audit finding is evidence. A remediation action is a change to a production
system with an availability, rollback and change-management surface. A tool
that can silently flip a security control is indistinguishable, from the
operating system's perspective, from an attacker or a mistaken administrator.
The following failure modes are unacceptable without an explicit, reviewed
design:

- disabling SMB signing, SMBv1, LLMNR or a firewall rule and locking out a
  management path;
- changing LSA protection or UAC and breaking an application that depended on
  the old behaviour;
- applying a "secure" value to a domain-controlled policy that is later
  overwritten by Group Policy, producing a false sense of remediation;
- partially applying a multi-value change when the process is cancelled;
- leaving no machine-readable record of who changed what, when, and with which
  approval.

## Preconditions for any future proposal

All of the following must be designed, reviewed and tested before a write
module can be merged. Missing any one keeps writes excluded.

1. **Explicit target binding.** The operation is bound to one local machine and
   one reviewed finding. There is no "fix all", no remote target and no scope
   rule that implicitly authorizes a write.
2. **Two-step confirmation.** A dry-run renders the exact before value, after
   value, registry path or API, and rollback value. A separate confirmation
   step names the change and requires an operator-entered confirmation token;
   a plan or a previously saved preset never counts.
3. **Backup and rollback.** The previous value is persisted in the evidence
   store before the write. Rollback is a first-class operation with its own
   confirmation and verification. A failed write must attempt rollback and
   report both outcomes.
4. **Least privilege and elevation.** The module refuses to run when the process
   lacks the required privilege instead of prompting through a shell. It must
   not spawn reg.exe, sc.exe, PowerShell or any other subprocess. Native APIs
   with explicit access masks are required.
5. **Allow-list only.** A fixed, reviewed set of controls; no arbitrary registry
   path, service name, command or script input. No value that disables logging,
   removes audit coverage, weakens authentication or opens a listener.
6. **Idempotence and verification.** Re-running a completed change is a no-op.
   After the write, the module re-reads the value and records the observed
   result. A mismatch is a failure, not a success message.
7. **Group Policy awareness.** For managed controls, the UI must warn when the
   effective value comes from domain policy and refuse to imply that a local
   change will persist.
8. **Cancellation boundary.** Cancellation is checked before the write. Once
   the write begins, the operation completes or rolls back; it is never reported
   as cancelled with an unknown state.
9. **Evidence and export.** Before/after values, operator confirmation, timing,
   result and rollback state are sealed with the operation and appear in JSON,
   CSV, HTML and PDF reports.
10. **Test matrix.** Unit tests for validation and rollback; integration tests
    against a disposable VM snapshot for each control; a documented restore
    drill. A test may not touch the developer's live host configuration.
11. **Threat review.** STRIDE-style review of local privilege boundaries,
    confused-deputy paths, TOCTOU between confirmation and write, and abuse of
    the rollback store.
12. **Legal review.** The engagement must explicitly authorize configuration
    changes, not merely testing. The default build must remain non-destructive
    for users who never opt in.

## Explicitly excluded forever

Even if a future write path is approved, these remain out of scope:

- disabling antivirus, logging, auditing or firewall protection;
- enabling SMBv1, LLMNR, WDigest or any credential-exposing protocol;
- creating accounts, adding privileges, installing services, drivers or
  scheduled tasks;
- changing boot configuration, secure boot, BitLocker or recovery settings;
- deleting event logs, shadow copies, backups or evidence;
- remote configuration changes, lateral movement or persistence;
- any change whose primary effect is to evade detection.

## Current build guarantees

- system.hardening is read-only and reports "not applied" for every control.
- No module imports a write-capable registry or service API for configuration.
- The scope service governs network destinations, not local write permission.
- Reports and evidence record observations only.

## Approval record

No approval exists. This document satisfies roadmap item 9.3 as a design
review; it does not authorize implementation. A future change requires a new
review with named reviewers, a tested rollback plan and an explicit product
decision recorded here.
