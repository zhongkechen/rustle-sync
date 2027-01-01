# SPDX-License-Identifier: MPL-2.0
# Verify a local Windows wheel without publishing or installing into system Python.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("rustle-wheel-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$previousPythonPath = $env:PYTHONPATH
try {
    Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    python (Join-Path $PSScriptRoot 'stage_python.py') (Join-Path $work 'source')
    python -m pip wheel --no-deps (Join-Path $work 'source') -w (Join-Path $work 'dist')
    $wheel = @(Get-ChildItem (Join-Path $work 'dist') -Filter '*.whl')
    if ($wheel.Count -ne 1) { throw 'Expected exactly one built wheel' }

    python -m venv (Join-Path $work 'venv')
    $python = Join-Path $work 'venv\Scripts\python.exe'
    $cli = Join-Path $work 'venv\Scripts\rustle-sync.exe'
    & $python -m pip install $wheel[0].FullName

    # The checkout and source staging directory must not shadow the wheel.
    Push-Location $work
    try {
        & $cli --version
        & $cli --help
        & $python -m unittest discover -s (Join-Path $repository 'python\tests') -p 'test_portable_cli.py' -v
        & $python -m unittest discover -s (Join-Path $repository 'python\tests') -p 'test_sample_config.py' -v
        # Exercise installed shared sync implementation, not just CLI metadata.
        # These modules use no unsupported Windows daemon or storage operations.
        foreach ($suite in @('test_portable_sync_primitives.py', 'test_portable_state_records.py', 'test_manifest_budget.py', 'test_ignore.py', 'test_version_order.py')) {
            & $python -m unittest discover -s (Join-Path $repository 'python\tests') -p $suite -v
        }
        & $python (Join-Path $PSScriptRoot 'test_text_contract.py') $cli
        & $python -I (Join-Path $PSScriptRoot 'test_native_dependencies.py')
    } finally {
        Pop-Location
    }
} finally {
    $env:PYTHONPATH = $previousPythonPath
    Remove-Item -LiteralPath $work -Recurse -Force
}
