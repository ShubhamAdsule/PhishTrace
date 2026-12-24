# Runs every lint, type, test and build check, then prints a summary.
# Exits with code 1 if any check fails.
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Setup

# Pytest's default temporary folder can be unreadable on Windows. Each run gets its own,
# and only that folder is removed afterwards.
$tempRoot = $env:LOCALAPPDATA
if (-not $tempRoot) { $tempRoot = [System.IO.Path]::GetTempPath() }
$testTemp = Join-Path $tempRoot ('PhishTrace-Tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testTemp | Out-Null
$pytestTemp = Join-Path $testTemp 'pytest'

$checks = @(
    @{ Name = 'Backend lint'; Directory = $BackendDir; Command = $VenvPython; Arguments = @('-m', 'ruff', 'check', '.') },
    @{ Name = 'Backend format'; Directory = $BackendDir; Command = $VenvPython; Arguments = @('-m', 'ruff', 'format', '--check', '.') },
    @{ Name = 'Backend types'; Directory = $BackendDir; Command = $VenvPython; Arguments = @('-m', 'mypy') },
    @{ Name = 'Backend tests'; Directory = $BackendDir; Command = $VenvPython; Arguments = @('-m', 'pytest', "--basetemp=$pytestTemp") },
    @{ Name = 'Frontend lint'; Directory = $FrontendDir; Command = $Npm; Arguments = @('run', 'lint') },
    @{ Name = 'Frontend types'; Directory = $FrontendDir; Command = $Npm; Arguments = @('run', 'typecheck') },
    @{ Name = 'Frontend tests'; Directory = $FrontendDir; Command = $Npm; Arguments = @('run', 'test') },
    @{ Name = 'Frontend build'; Directory = $FrontendDir; Command = $Npm; Arguments = @('run', 'build') }
)

$failed = @()
try {
    foreach ($check in $checks) {
        Write-Host "`n=== $($check.Name) ===" -ForegroundColor Cyan
        try {
            Invoke-Native $check.Directory $check.Command $check.Arguments
        } catch {
            Write-Host $_.Exception.Message -ForegroundColor Red
            $failed += $check.Name
        }
    }
} finally {
    $leaf = Split-Path -Leaf $testTemp
    if ($leaf -match '^PhishTrace-Tests-[0-9a-f]{32}$' -and (Test-Path -LiteralPath $testTemp)) {
        try {
            Remove-Item -LiteralPath $testTemp -Recurse -Force
        } catch {
            Write-Host "Could not remove the temporary folder $testTemp" -ForegroundColor Yellow
        }
    }
}

Write-Host ''
if ($failed.Count -gt 0) {
    Write-Host "FAILED: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "All $($checks.Count) checks passed." -ForegroundColor Green
exit 0
