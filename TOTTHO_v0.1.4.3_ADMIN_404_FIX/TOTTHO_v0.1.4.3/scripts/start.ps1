$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

# Refuse to launch from an extracted code-only patch folder.
foreach ($RequiredFile in @('requirements.txt', 'run.py')) {
    if (-not (Test-Path (Join-Path $ProjectRoot $RequiredFile) -PathType Leaf)) {
        Write-Host '[STOP] This is a code-only update patch, not the full TOTTHO project.' -ForegroundColor Red
        Write-Host 'Merge this patch into the existing project root first. The root must contain run.py and requirements.txt.' -ForegroundColor Yellow
        exit 2
    }
}

$env:PYTHONUTF8 = '1'

Write-Host '======================================================' -ForegroundColor Cyan
Write-Host 'TOTTHO SERVER START' -ForegroundColor Cyan
Write-Host '======================================================' -ForegroundColor Cyan

$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $VenvPython -PathType Leaf)) {
    Write-Host '[ERROR] Virtual environment was not found.' -ForegroundColor Red
    Write-Host 'Run setup.bat first, then run start.bat again.' -ForegroundColor Yellow
    exit 1
}

Write-Host '[1/2] Checking required Python packages...' -ForegroundColor Cyan
& $VenvPython -c 'import flask, dotenv, cryptography' 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Some packages are missing. Installing requirements.txt...' -ForegroundColor Yellow
    & $VenvPython -m pip install -r (Join-Path $ProjectRoot 'requirements.txt')
    if ($LASTEXITCODE -ne 0) {
        Write-Host '[ERROR] Package installation failed. Check your internet connection.' -ForegroundColor Red
        exit 1
    }
}

Write-Host '[2/2] Starting TOTTHO...' -ForegroundColor Cyan
Write-Host 'Website: http://127.0.0.1:5000' -ForegroundColor Green
Write-Host 'The private Admin Control URL will be printed below by the server.' -ForegroundColor Yellow
Write-Host 'Press CTRL+C in this window to stop the server.' -ForegroundColor Yellow
Write-Host ''

& $VenvPython (Join-Path $ProjectRoot 'run.py')
$ServerExitCode = $LASTEXITCODE
if ($ServerExitCode -ne 0) {
    Write-Host ''
    Write-Host ("[ERROR] Server exited with code {0}." -f $ServerExitCode) -ForegroundColor Red
}
exit $ServerExitCode
