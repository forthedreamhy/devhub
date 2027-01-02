<#
.SYNOPSIS
    Build DevHub pure-Rust Windows Desktop Client (and optionally bundle local devhub.exe server).
.EXAMPLE
    .\windows-client\build-windows.ps1
    .\windows-client\build-windows.ps1 -BundleServer
#>
param(
    [switch]$BundleServer,
    [string]$OutDir = "dist\windows"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ClientDir = Join-Path $RepoRoot "windows-client"
$TargetOut = Join-Path $RepoRoot $OutDir

Write-Host "==> Building devhub-client.exe (release)..." -ForegroundColor Cyan
Push-Location $ClientDir
try {
    cargo build --release
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force -Path $TargetOut | Out-Null
Copy-Item (Join-Path $ClientDir "target\release\devhub-client.exe") (Join-Path $TargetOut "devhub-client.exe") -Force

if ($BundleServer) {
    Write-Host "==> Building devhub.exe server (release) for single-machine bundle..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        cargo build --release
    } finally {
        Pop-Location
    }
    Copy-Item (Join-Path $RepoRoot "target\release\devhub.exe") (Join-Path $TargetOut "devhub.exe") -Force
    foreach ($asset in @("index.html", "client_credentials.js", "favicon.svg", "favicon.ico", "config.example.json")) {
        $src = Join-Path $RepoRoot $asset
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $TargetOut $asset) -Force
        }
    }
}

Write-Host "`nBuild completed! Output directory: $TargetOut" -ForegroundColor Green
Get-ChildItem $TargetOut | Format-Table Name, Length, LastWriteTime
