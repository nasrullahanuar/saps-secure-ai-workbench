# Start or refresh the temporary classroom link. Run from a normal PowerShell window:
#   powershell -ExecutionPolicy Bypass -File scripts\start_public_demo.ps1
#
# It starts the Cloudflare Quick Tunnel if it is not running, puts the tunnel's hostname in the
# gitignored deployment.env, then restarts the app on loopback port 18190.
# It never changes or prints passwords, authenticator keys or the tunnel passphrase.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$demo = Join-Path $root "data\public-demo"
$envFile = Join-Path $demo "deployment.env"
$python = Join-Path $root ".venv\Scripts\python.exe"
$origin = "http://127.0.0.1:18190"
if (-not (Test-Path $envFile)) { throw "Missing $envFile. Follow 'Temporary free classroom URL' in README.md first." }

# 1. Keep a running tunnel, because a new tunnel gets a new link.
$tunnelLog = Join-Path $demo "cloudflared.log"
$tunnel = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" | Where-Object { $_.CommandLine -like "*$origin*" }
if (-not $tunnel) {
    $command = Get-Command cloudflared -ErrorAction SilentlyContinue
    $candidates = @($(if ($command) { $command.Source }), "${env:ProgramFiles(x86)}\cloudflared\cloudflared.exe",
                    "$env:ProgramFiles\cloudflared\cloudflared.exe",
                    "$env:LOCALAPPDATA\Programs\CloudflareTunnel\cloudflared.exe")
    $cloudflared = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $cloudflared) { throw "cloudflared is not installed." }
    if (Test-Path $tunnelLog) { Move-Item $tunnelLog "$tunnelLog.old" -Force }
    Start-Process $cloudflared -WindowStyle Hidden -ArgumentList @(
        "tunnel", "--no-autoupdate", "--url", $origin, "--logfile", "`"$tunnelLog`"")
}
$hostname = $null
foreach ($attempt in 1..45) {
    if (Test-Path $tunnelLog) {
        $match = Select-String -Path $tunnelLog -Pattern "https://([a-z0-9-]+\.trycloudflare\.com)" | Select-Object -Last 1
        if ($match) { $hostname = $match.Matches[0].Groups[1].Value; break }
    }
    Start-Sleep -Seconds 1
}
if (-not $hostname) { throw "The tunnel did not return a link. Check $tunnelLog and the internet connection." }

# 2. Record the hostname and the deployed commit. Every other setting is kept as it is.
$revision = git rev-parse HEAD
$lines = Get-Content $envFile | Where-Object { $_ -notmatch "^(SAPS_CLOUDFLARE_TUNNEL_HOST|SAPS_BUILD_REVISION)=" }
$lines = @($lines) + "SAPS_CLOUDFLARE_TUNNEL_HOST=$hostname" + "SAPS_BUILD_REVISION=$revision"
[IO.File]::WriteAllLines($envFile, $lines)
foreach ($line in $lines) {
    if ($line -match "^\s*([A-Z_]+)=(.*)$") { Set-Item -Path "env:$($matches[1])" -Value $matches[2] }
}

# 3. Restart only this app's server, then wait until it answers.
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*uvicorn app.main:app*--port 18190*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
Start-Process $python -WindowStyle Hidden -WorkingDirectory $root `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18190" `
    -RedirectStandardOutput (Join-Path $demo "origin.log") -RedirectStandardError (Join-Path $demo "origin-error.log")
$ready = $false
foreach ($attempt in 1..60) {
    try {
        if ((Invoke-WebRequest "$origin/login" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { $ready = $true; break }
    } catch { Start-Sleep -Seconds 1 }
}
if (-not $ready) { throw "The app did not start. Check data\public-demo\origin-error.log." }
try { Invoke-RestMethod "http://127.0.0.1:11434/api/tags" -TimeoutSec 5 | Out-Null }
catch { Write-Warning "Ollama is not running. Sign-in and the DBMS tests work, but AI drafting does not." }

Write-Host "Running commit $($revision.Substring(0, 7)) at https://$hostname"
Write-Host "Keep this PC on, awake and online. Run this script again after a restart; the link will change."
