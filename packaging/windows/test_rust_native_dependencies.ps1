# SPDX-License-Identifier: MPL-2.0
# Called with the canonical staging tree and disposable build directory.
# Build the actual CLI with its opt-in dependency probe, not a release artifact.
param (
    [Parameter(Mandatory = $true)][string]$Stage,
    [Parameter(Mandatory = $true)][string]$Work,
    [Parameter(Mandatory = $true)][string]$Toolchain,
    [Parameter(Mandatory = $true)][string]$Target
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($Target -ne 'x86_64-pc-windows-msvc') { throw 'Expected native x64 MSVC target' }

$environmentNames = @(
    'OPENSSL_NO_VENDOR', 'X86_64_PC_WINDOWS_MSVC_OPENSSL_NO_VENDOR',
    'OPENSSL_RUST_USE_NASM', 'OPENSSL_SRC_PERL',
    'OPENSSL_CONF', 'OPENSSL_MODULES', 'PATH'
)
$savedEnvironment = @{}
foreach ($name in $environmentNames) {
    $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
try {
    # The locked openssl-src crate builds OpenSSL itself. Force the vendored
    # path and the source crate's documented non-assembly build option so the
    # probe does not need external OpenSSL or NASM packages. Perl is installed
    # on the Windows-2025 runner and is needed only during compilation.
    $env:OPENSSL_NO_VENDOR = '0'
    $env:X86_64_PC_WINDOWS_MSVC_OPENSSL_NO_VENDOR = '0'
    $env:OPENSSL_RUST_USE_NASM = '0'
    $env:OPENSSL_SRC_PERL = (Get-Command perl.exe -ErrorAction Stop).Source
    & $env:OPENSSL_SRC_PERL -v

    Push-Location $Stage
    try {
        rustup run $Toolchain cargo build --locked --release --target $Target --bin rustle-sync --features windows-native-deps-probe
    } finally {
        Pop-Location
    }
    $runtime = Join-Path $Work 'native-dependency-runtime'
    New-Item -ItemType Directory -Path $runtime | Out-Null
    $binary = Join-Path $runtime 'rustle-sync.exe'
    Copy-Item (Join-Path $env:CARGO_TARGET_DIR "$Target\release\rustle-sync.exe") $binary
    # The opt-in variant must satisfy the same PE dependency contract as
    # the ordinary executable; verify before restricting the Python PATH.
    python (Join-Path $PSScriptRoot 'pe_runtime_imports.py') $binary --check-cli
    # The copied executable is alone in its directory; no compiler, Perl,
    # Cargo, external OpenSSL or SQLite DLL paths are available to its loader.
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    Remove-Item Env:OPENSSL_CONF -ErrorAction SilentlyContinue
    Remove-Item Env:OPENSSL_MODULES -ErrorAction SilentlyContinue
    Push-Location $runtime
    try {
        & $binary native-dependency-probe
        if (@(Get-ChildItem -Force).Count -ne 1) {
            throw 'Native dependency probe left unexpected runtime files'
        }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process')
    }
}
