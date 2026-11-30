# Start the SAPS lab on this computer only: http://127.0.0.1:8000
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "Virtual environment missing. Follow Setup in README.md first." }

& $python -m scripts.setup_env
if ($LASTEXITCODE -ne 0) { throw "Could not prepare .env" }

try {
    Invoke-RestMethod "http://127.0.0.1:11434/api/tags" -TimeoutSec 5 | Out-Null
} catch {
    Write-Warning "Ollama is not running. Sign-in works, but start 'ollama serve' for Search and Workflows."
}

Write-Host "Open http://127.0.0.1:8000 (press Ctrl+C here to stop)"
& $python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
exit $LASTEXITCODE
