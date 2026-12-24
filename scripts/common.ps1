# Shared helpers. Dot-sourced by the other scripts.
# Keep these scripts ASCII-only: Windows PowerShell 5.1 misreads UTF-8 without a BOM.

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $RepoRoot 'backend'
$FrontendDir = Join-Path $RepoRoot 'frontend'
$VenvPython = Join-Path $BackendDir '.venv\Scripts\python.exe'
# npm.cmd, not npm: the npm.ps1 shim is blocked by the default execution policy.
$Npm = 'npm.cmd'

function Invoke-Native {
    # Runs an executable in a directory and throws if it exits with an error.
    param(
        [Parameter(Mandatory = $true)] [string] $Directory,
        [Parameter(Mandatory = $true)] [string] $Command,
        [string[]] $Arguments = @()
    )
    Push-Location $Directory
    try {
        & $Command @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "'$Command $($Arguments -join ' ')' exited with code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

function Assert-Setup {
    $modules = Join-Path $FrontendDir 'node_modules'
    if (-not ((Test-Path $VenvPython) -and (Test-Path $modules))) {
        throw 'Dependencies are not installed. Run scripts\setup.ps1 first.'
    }
}
