$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:PYTHONIOENCODING = 'utf-8'
$candidates = @()
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
if ($pythonCommand) { $candidates += $pythonCommand.Source }
$candidates += Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$pythonPath = $null
foreach ($candidate in ($candidates | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    try {
        & $candidate -c 'import sqlite3, http.server, cryptography' 2>$null
        if ($LASTEXITCODE -eq 0) { $pythonPath = $candidate; break }
    } catch { continue }
}
if (-not $pythonPath) {
    Write-Host 'Python 3 with cryptography was not found. Install requirements.txt in your Python environment.'
    exit 1
}
Write-Host 'Starting project management platform...'
& $pythonPath -u (Join-Path $PSScriptRoot 'server.py') --open-browser
exit $LASTEXITCODE
