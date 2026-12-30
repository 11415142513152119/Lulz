[CmdletBinding()]
param(
    [string]$OutDir,
    [string]$CertificateThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$RequireSignature
)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot can be empty when the script is launched through `powershell -File`
# in a minimal host; fall back to the invocation path before resolving the root.
$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = (Resolve-Path (Join-Path $scriptRoot '..')).Path
if (-not $OutDir) { $OutDir = Join-Path $root 'target\dist' }
Push-Location $root
try {
    cargo build --release --offline --bin LULZ
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $versionLine = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "([^"]+)"' | Select-Object -First 1
    if (-not $versionLine) { throw 'could not read the package version from Cargo.toml' }
    $version = $versionLine.Matches[0].Groups[1].Value

    $exe = Join-Path $root 'target\release\LULZ.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw "missing release binary: $exe" }

    $signed = $false
    if ($CertificateThumbprint) {
        $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if (-not $signtool) {
            $kits = 'C:\Program Files (x86)\Windows Kits\10\bin'
            $signtool = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending | Select-Object -First 1
        }
        if (-not $signtool) { throw 'signtool.exe was not found; install the Windows SDK signing tools' }
        $signtoolPath = if ($signtool -is [System.Management.Automation.ApplicationInfo]) { $signtool.Source } else { $signtool.FullName }
        & $signtoolPath sign /sha1 $CertificateThumbprint /fd SHA256 /td SHA256 /tr $TimestampUrl $exe
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed with exit code $LASTEXITCODE" }
        & $signtoolPath verify /pa /all $exe
        if ($LASTEXITCODE -ne 0) { throw "signtool verify failed with exit code $LASTEXITCODE" }
        $signed = $true
    } elseif ($RequireSignature) {
        throw 'RequireSignature was requested, but no -CertificateThumbprint was supplied'
    }

    $resolvedOut = [System.IO.Path]::GetFullPath($OutDir)
    $stage = Join-Path $resolvedOut "LULZ-$version-portable"
    $resolvedStage = [System.IO.Path]::GetFullPath($stage)
    if (-not $resolvedStage.StartsWith($resolvedOut, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "refusing to clean a staging directory outside $resolvedOut"
    }
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stage 'LULZ-data') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stage 'docs') -Force | Out-Null

    Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'LULZ.exe')
    Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $root 'SECURITY.md') -Destination $stage
    Get-ChildItem -LiteralPath (Join-Path $root 'docs') -Filter '*.md' |
        Copy-Item -Destination (Join-Path $stage 'docs')
    Copy-Item -LiteralPath (Join-Path $root 'assets') -Destination (Join-Path $stage 'assets') -Recurse

    $dataReadme = @(
        'This directory is used by `LULZ.exe --portable` for configuration, sessions and reports.',
        'Keep it beside the executable and back it up before replacing the portable folder.'
    ) -join [Environment]::NewLine
    Set-Content -LiteralPath (Join-Path $stage 'LULZ-data\README.txt') -Value $dataReadme -Encoding utf8

    $hashLines = Get-ChildItem -LiteralPath $stage -File -Recurse |
        Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
        Sort-Object FullName |
        ForEach-Object {
            $relative = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $relative"
        }
    Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Value $hashLines -Encoding ascii

    $zip = Join-Path $resolvedOut "LULZ-$version-portable.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal
    $zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$zip.sha256" -Value "$zipHash  $(Split-Path -Leaf $zip)" -Encoding ascii

    Write-Output "portable: $zip"
    Write-Output "sha256:  $zipHash"
    Write-Output "signed:  $signed"
    if (-not $signed) {
        Write-Output 'signing: UNSIGNED - pass -CertificateThumbprint <thumbprint> to sign and timestamp'
    }
} finally {
    Pop-Location
}
