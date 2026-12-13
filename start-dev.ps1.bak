# SecureCode AI — Local Development Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$nodeBin = Join-Path $root ".tools\node"
$venvPy = Join-Path $root "scanner-service\.venv\Scripts\python.exe"

if (Test-Path $nodeBin) {
  $env:PATH = "$nodeBin;$env:PATH"
}

$env:SEMGREP_SEND_METRICS = "off"
$env:SEMGREP_ENABLE_VERSION_CHECK = "0"

Write-Host "Starting SecureCode AI Scanner Service (port 8001)..." -ForegroundColor Cyan
$scannerProc = Start-Process -FilePath $venvPy -ArgumentList "-m","uvicorn","app.main:app","--host","127.0.0.1","--port","8001" -WorkingDirectory (Join-Path $root "scanner-service") -PassThru

Write-Host "Starting SecureCode AI Backend API (port 4000)..." -ForegroundColor Cyan
$backendProc = Start-Process -FilePath (Join-Path $nodeBin "npm.cmd") -ArgumentList "run","dev" -WorkingDirectory (Join-Path $root "backend") -PassThru

Write-Host "Starting SecureCode AI Frontend (port 5173)..." -ForegroundColor Cyan
$frontendProc = Start-Process -FilePath (Join-Path $nodeBin "npm.cmd") -ArgumentList "run","dev" -WorkingDirectory (Join-Path $root "frontend") -PassThru

Write-Host "`nAll 3 SecureCode AI services launched!" -ForegroundColor Green
Write-Host "  Frontend : http://localhost:5173"
Write-Host "  Backend  : http://127.0.0.1:4000"
Write-Host "  Scanner  : http://127.0.0.1:8001"
Write-Host "`nPress Enter to stop all services..." -ForegroundColor Yellow
Read-Host | Out-Null

foreach ($p in @($frontendProc, $backendProc, $scannerProc)) {
  if ($p -and -not $p.HasExited) {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
}
