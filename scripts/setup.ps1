# Installs project-local dependencies from the lockfiles. Safe to run again.
. (Join-Path $PSScriptRoot 'common.ps1')

function Find-Python {
    $candidates = @(
        @{ Command = 'py'; Arguments = @('-3.13') },
        @{ Command = 'python'; Arguments = @() }
    )
    foreach ($candidate in $candidates) {
        if (-not (Get-Command $candidate.Command -ErrorAction SilentlyContinue)) { continue }
        $probe = $candidate.Arguments + @('-c', 'import sys; sys.exit(sys.version_info[:2] != (3, 13))')
        try { & $candidate.Command @probe } catch { continue }
        if ($LASTEXITCODE -eq 0) { return $candidate }
    }
    throw 'Python 3.13 was not found. Install it from python.org, then run this script again.'
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw 'Node.js was not found. Install Node.js 24, then run this script again.'
}
$nodeVersion = [version]((& node --version).TrimStart('v'))
if ($nodeVersion -lt [version]'24.15.0') {
    throw "Node.js 24.15 or newer is required; found $nodeVersion."
}

if (-not (Test-Path $VenvPython)) {
    Write-Host 'Creating backend virtual environment...'
    $python = Find-Python
    Invoke-Native $BackendDir $python.Command ($python.Arguments + @('-m', 'venv', '.venv'))
}

Write-Host 'Installing backend dependencies (hash-verified)...'
Invoke-Native $BackendDir $VenvPython @(
    '-m', 'pip', 'install', '--quiet', '--disable-pip-version-check',
    '--require-hashes', '-r', 'requirements-dev.lock'
)

Write-Host 'Installing frontend dependencies...'
Invoke-Native $FrontendDir $Npm @('ci', '--no-fund', '--no-audit')

$envFile = Join-Path $RepoRoot '.env'
if (-not (Test-Path $envFile)) {
    Copy-Item (Join-Path $RepoRoot '.env.example') $envFile
    Write-Host 'Created .env from .env.example.'
}

Write-Host 'Setup complete. Start the application with scripts\dev.ps1.' -ForegroundColor Green
