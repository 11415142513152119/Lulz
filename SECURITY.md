# Security policy

## Supported versions

| version | supported |
|---|---|
| 0.1.x | yes — current native build |
| older | no |

LULZ? is a local desktop application; it has no server component and no
telemetry. Security reports should include the affected module or screen, the
exact command or UI path, the observed behaviour and the smallest reproduction
that stays inside your own lab.

Please do **not** test against third-party systems, include live credentials,
tokens or personal data in a report, or attach captures that contain operator
secrets. Open a private issue in the repository or contact the repository owner
through the hosting account; do not publish an exploit before it has been
reviewed.

## Safety model

LULZ? is built for authorized testing and lab work. The following are permanent
boundaries, not optional features:

- every non-loopback socket target must match the operator's explicit scope list
  (host, wildcard or IPv4 CIDR); loopback access is separately opt-in;
- modules are read-only with respect to targets and never install, persist,
  execute a remote shell or change remote policy;
- there is no malware, RAT/C2, credential/token theft, phishing, brute force,
  credential stuffing, DoS/DDoS, account takeover, evasion, destructive attack,
  automated exploitation, people search, doxxing or Wi-Fi password extraction;
- no Python runtime, shell command execution, third-party binaries or hidden
  network calls are used by modules;
- secrets are redacted from logs, presets, schedules and crash reports;
- TLS inspection validates the chain and never silently disables verification;
- evidence snapshots are sealed with SHA-256 and the ledger is local.

Packet capture is passive and may require Administrator for the live Windows
raw-socket path. The application does not request elevation by itself.

## Data handling

Configuration, sessions, evidence and reports live in the operator-selected data
directory: `%APPDATA%\LULZ` by default, `LULZ-data\` beside the executable with
`--portable`, or the path in `LULZ_DATA_DIR`. Capture mode uses an isolated
`.capture-data` directory. Nothing is uploaded. The application does not contain
a signing key, auto-updater or crash-upload endpoint.

## Release integrity

Portable builds are hashed in `SHA256SUMS.txt` and the ZIP is accompanied by a
`.sha256` file. Releases are **unsigned by default** unless the operator supplies
a trusted code-signing certificate to `scripts/package.ps1`; verify the signature
before deployment when one is present.
