$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$binaryCandidates = @(
    (Join-Path $PSScriptRoot 'devhub.exe'),
    (Join-Path $PSScriptRoot 'target\release\devhub.exe')
)

$devhubBin = $null
foreach ($candidate in $binaryCandidates) {
    if (Test-Path -LiteralPath $candidate) {
        $devhubBin = $candidate
        break
    }
}

if (-not $devhubBin) {
    $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if ($cargo) {
        Write-Host 'Building DevHub release binary...'
        & $cargo.Source build --release
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'target\release\devhub.exe'))) {
            $devhubBin = Join-Path $PSScriptRoot 'target\release\devhub.exe'
        }
    }
}

if (-not $devhubBin) {
    Write-Host 'devhub.exe was not found and cargo is unavailable. Please install Rust and run "cargo build --release".'
    exit 1
}

$certDir = Join-Path $PSScriptRoot 'certs'
if (-not (Test-Path -LiteralPath $certDir)) { New-Item -ItemType Directory -Path $certDir | Out-Null }
$certFile = Join-Path $certDir 'localhost.pem'
$keyFile = Join-Path $certDir 'localhost-key.pem'
$loginKeyFile = Join-Path $certDir 'login-private-key.pem'
if (-not (Test-Path -LiteralPath $certFile) -and -not (Test-Path -LiteralPath $keyFile)) {
    & $devhubBin generate-cert --directory $certDir
}
if (-not (Test-Path -LiteralPath $loginKeyFile)) {
    & $devhubBin generate-login-key --output $loginKeyFile
}

Write-Host 'Starting DevHub...'
& $devhubBin --config (Join-Path $PSScriptRoot 'config.json') --db (Join-Path $PSScriptRoot 'project.db') --static-root $PSScriptRoot --open-browser @args
exit $LASTEXITCODE
