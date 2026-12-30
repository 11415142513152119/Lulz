# LULZ? release and portable packaging

LULZ? ships as a single native `LULZ.exe`. The packaging script produces a
self-contained portable ZIP, a SHA-256 manifest and, when a code-signing
certificate is supplied, an Authenticode-signed binary.

## Build and stage

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1
```

This runs `cargo build --release --offline --bin LULZ`, then writes
`target\dist\LULZ-<version>-portable\` and `LULZ-<version>-portable.zip`.
The staged tree contains:

- `LULZ.exe` — the GUI and self-test entry point;
- `LULZ-data\` — the directory used by `LULZ.exe --portable`;
- `docs\` — the operator and engineering documentation;
- `assets\` — identity media and the EXIF self-test fixture;
- `README.md`, `LICENSE`, `SECURITY.md`;
- `SHA256SUMS.txt` covering every staged file.

Run the staged binary with:

```powershell
.\LULZ.exe --portable
```

`--portable` stores configuration, sessions and reports beside the executable.
Without it, the default `%APPDATA%\LULZ` location is used. An explicit
`LULZ_DATA_DIR` always takes precedence. Capture mode still isolates its own
data directory.

## Release signing

Pass a certificate thumbprint from the Windows certificate store:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -CertificateThumbprint <SHA-1-thumbprint>
```

The script locates `signtool.exe` (PATH or the installed Windows SDK), signs
with SHA-256 and RFC 3161 timestamping, and then runs `signtool verify /pa /all`.
If signing was requested and either step fails, packaging fails.

Use `-RequireSignature` in CI to make a missing certificate a hard error:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -CertificateThumbprint $env:LULZ_SIGN_CERT -RequireSignature
```

The project does not contain a signing key and does not auto-generate one.
A release is unsigned until the operator supplies a trusted code-signing
certificate. The ZIP is still hashed so an unsigned build can be verified
before it is signed or distributed.

## Verification checklist

```powershell
cargo fmt --check
cargo test --offline --bin LULZ
cargo clippy --offline --bin LULZ -- -D warnings
cargo build --release --offline --bin LULZ
target\release\LULZ.exe --self-test
target\release\LULZ.exe --self-test --online
target\release\LULZ.exe --capture target\capture-final
```

`--self-test` must print `result: pass`. Capture must report every frame saved.
Then run the package script and verify `SHA256SUMS.txt` and, when signed,
`signtool verify /pa /all target\dist\LULZ-<version>-portable\LULZ.exe`.

## What packaging does not do

- It does not install a service, create persistence or modify machine policy.
- It does not include operator sessions, captured evidence or `.capture-data`.
- It does not generate, export or upload private keys.
- It does not submit telemetry or contact update servers.
