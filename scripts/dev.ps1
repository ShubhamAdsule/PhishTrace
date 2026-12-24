# Starts the backend and frontend in this window. Press Ctrl+C to stop both.
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Setup

function Test-Port([int] $Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $Port); return $true }
    catch { return $false }
    finally { $client.Close() }
}

Push-Location $BackendDir
try {
    $ports = & $VenvPython -c 'from phishtrace.config import Settings; s = Settings(); print(s.backend_port, s.frontend_port)'
    if ($LASTEXITCODE -ne 0) { throw 'Invalid configuration. Check .env.' }
} finally {
    Pop-Location
}
$backendPort, $frontendPort = $ports.Trim().Split(' ') | ForEach-Object { [int] $_ }

foreach ($port in @($backendPort, $frontendPort)) {
    if (Test-Port $port) {
        throw "Port $port is already in use. Stop that process or change the port in .env."
    }
}

$backend = Start-Process -FilePath $VenvPython -ArgumentList '-m', 'phishtrace' `
    -WorkingDirectory $BackendDir -NoNewWindow -PassThru
try {
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Port $backendPort)) {
        if ($backend.HasExited) { throw 'The backend stopped during startup. See the output above.' }
        if ((Get-Date) -gt $deadline) { throw 'The backend did not start within 30 seconds.' }
        Start-Sleep -Milliseconds 250
    }

    Write-Host "PhishTrace: http://127.0.0.1:$frontendPort (Ctrl+C to stop)" -ForegroundColor Green

    # Vite is run through node directly: npm.cmd would interrupt Ctrl+C with a
    # "Terminate batch job" prompt.
    Push-Location $FrontendDir
    try { & node 'node_modules/vite/bin/vite.js' } finally { Pop-Location }
} finally {
    # The reloader runs the server in a child process, so stop the whole tree.
    if (-not $backend.HasExited) {
        & taskkill.exe /PID $backend.Id /T /F | Out-Null
    }
}
