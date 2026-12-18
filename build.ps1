# Builds the Rust dumper and drops the binary in ..\build next to the other tools.
$ErrorActionPreference = 'Stop'

$cargo = 'cargo.exe'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

& $cargo build --release --manifest-path (Join-Path $root 'Cargo.toml')
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

$output = Join-Path (Split-Path -Parent $root) 'build'
New-Item -ItemType Directory -Force -Path $output | Out-Null

$binary = Join-Path $root 'target\release\memdump.exe'
Copy-Item $binary (Join-Path $output 'memdump.exe') -Force

Write-Host "Built $(Join-Path $output 'memdump.exe')"
