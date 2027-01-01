# SPDX-License-Identifier: MPL-2.0
# Build and test the MSVC bootstrap only. Never install or publish an artifact.
param([switch]$ValidateDevelopmentZip)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$toolchain = 'stable-x86_64-pc-windows-msvc'
$target = 'x86_64-pc-windows-msvc'
# Vendored OpenSSL generates deeply nested source and object paths. Use the
# runner-owned short temp root (e.g. D:\a\_temp) rather than the much longer
# per-user TEMP directory on Actions. Keep a fresh, random work directory for
# both the bootstrap and source probe; never reuse an existing build tree.
$tempRoot = [System.IO.Path]::GetTempPath()
if ($env:RUNNER_TEMP -and (Test-Path -LiteralPath $env:RUNNER_TEMP -PathType Container)) {
    $tempRoot = $env:RUNNER_TEMP
}
$work = Join-Path $tempRoot ('rs-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Path $work | Out-Null
Write-Host "MSVC bootstrap work directory: $work"
$previousTarget = $env:CARGO_TARGET_DIR
$previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    rustup toolchain install $toolchain --profile minimal
    rustup run $toolchain rustc -Vv
    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    # Compile the Windows target with the static MSVC C runtime so the
    # executable does not silently rely on hosted-runner redistributables.
    # Encoded flags override ambient RUSTFLAGS and apply to target crates.
    $env:CARGO_ENCODED_RUSTFLAGS = "-C$([char]31)target-feature=+crt-static"
    $cfg = rustup run $toolchain rustc --target $target -C target-feature=+crt-static --print cfg
    if ($cfg -notcontains 'target_feature="crt-static"') { throw 'Static CRT configuration missing' }
    python -m unittest discover -s $PSScriptRoot -p 'test_pe_runtime_imports.py' -v
    $stage = Join-Path $work 'source'
    python (Join-Path $PSScriptRoot 'stage_rust.py') stage $stage

    Push-Location $stage
    try {
        rustup run $toolchain cargo test --locked --target $target
        rustup run $toolchain cargo build --locked --release --target $target --bin rustle-sync
        rustup run $toolchain cargo package --locked --allow-dirty --no-verify
        $packages = @(Get-ChildItem (Join-Path $env:CARGO_TARGET_DIR 'package') -Filter '*.crate')
        if ($packages.Count -ne 1) { throw 'Expected exactly one built source package' }
        python (Join-Path $PSScriptRoot 'stage_rust.py') verify $packages[0].FullName
    } finally {
        Pop-Location
    }

    # Copy the standalone executable out of the build tree. Validate the PE
    # machine type, then run the production-optimized bootstrap on Windows.
    $binary = Join-Path $work 'rustle-sync.exe'
    Copy-Item (Join-Path $env:CARGO_TARGET_DIR "$target\release\rustle-sync.exe") $binary
    $bytes = [System.IO.File]::ReadAllBytes($binary)
    $pe = [BitConverter]::ToInt32($bytes, 0x3c)
    if (
        [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d -or
        [BitConverter]::ToUInt32($bytes, $pe) -ne 0x00004550 -or
        [BitConverter]::ToUInt16($bytes, $pe + 4) -ne 0x8664
    ) {
        throw 'Not a Windows AMD64 PE executable'
    }
    # Inspect both normal and delay imports and run all CLI/refusal checks
    # from a clean directory with system-only PATH, even outside PRs.
    python (Join-Path $PSScriptRoot 'pe_runtime_imports.py') $binary --check-cli
    Push-Location $work
    try {
        & $binary --version
        & $binary --help
        & $binary serve --dump-sample-config
        & $binary serve --print-config
        python (Join-Path $PSScriptRoot 'test_text_contract.py') $binary
    } finally {
        Pop-Location
    }
    if ($ValidateDevelopmentZip) {
        python -m unittest discover -s $PSScriptRoot -p 'test_cli_bootstrap_zip.py' -v
        python (Join-Path $PSScriptRoot 'cli_bootstrap_zip.py') $binary (Join-Path $work 'development-zip')
    }
    & (Join-Path $PSScriptRoot 'test_rust_native_dependencies.ps1') -Stage $stage -Work $work -Toolchain $toolchain -Target $target
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
    $env:CARGO_TARGET_DIR = $previousTarget
    Remove-Item -LiteralPath $work -Recurse -Force
}
