$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

# This ZIP is a code-only update patch, not a standalone application package.
$MissingProjectFiles = @()
foreach ($RequiredFile in @('requirements.txt', 'run.py')) {
    if (-not (Test-Path (Join-Path $ProjectRoot $RequiredFile) -PathType Leaf)) {
        $MissingProjectFiles += $RequiredFile
    }
}
if ($MissingProjectFiles.Count -gt 0) {
    Write-Host ''
    Write-Host '[STOP] This is a code-only TOTTHO update patch, not the full project folder.' -ForegroundColor Red
    Write-Host 'Do NOT run setup.bat from the extracted patch folder.' -ForegroundColor Yellow
    Write-Host 'Copy/merge the files and folders from this patch into your existing TOTTHO project root.' -ForegroundColor Yellow
    Write-Host 'The correct project root must contain run.py and requirements.txt.' -ForegroundColor Yellow
    Write-Host 'Keep your existing instance, .env, and .venv folders. Do not delete your database or uploads.' -ForegroundColor Yellow
    Write-Host 'Then open PowerShell in that existing project root and run .\setup.bat.' -ForegroundColor Green
    Write-Host ''
    exit 2
}

$env:PYTHONUTF8 = '1'

Write-Host '======================================================' -ForegroundColor Cyan
Write-Host 'TOTTHO - WINDOWS SETUP' -ForegroundColor Cyan
Write-Host '======================================================' -ForegroundColor Cyan
Write-Host ''

function Test-PythonCandidate {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [string[]]$PrefixArgs = @()
    )
    try {
        $output = & $Command @PrefixArgs -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        $exitCode = $LASTEXITCODE
        if ($exitCode -eq 0 -and $output) {
            $versionLine = ($output | Select-Object -First 1).ToString().Trim()
            $parts = $versionLine.Split('.')
            if ($parts.Count -ge 2) {
                $major = [int]$parts[0]
                $minor = [int]$parts[1]
                return ($major -gt 3 -or ($major -eq 3 -and $minor -ge 11))
            }
        }
    }
    catch {
        # Try the next Python installation candidate.
    }
    return $false
}

$Candidates = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    $Candidates += @{ Command = 'py'; Args = @('-3.13') }
    $Candidates += @{ Command = 'py'; Args = @('-3.12') }
    $Candidates += @{ Command = 'py'; Args = @('-3.11') }
}
if (Get-Command python -ErrorAction SilentlyContinue) {
    $Candidates += @{ Command = 'python'; Args = @() }
}

$ProgramFilesRoot = $env:ProgramFiles
$LocalPythonRoot = Join-Path $env:LOCALAPPDATA 'Programs\Python'
foreach ($version in @('313', '312', '311')) {
    $Candidates += @{ Command = (Join-Path $ProgramFilesRoot "Python$version\python.exe"); Args = @() }
    $Candidates += @{ Command = (Join-Path $LocalPythonRoot "Python$version\python.exe"); Args = @() }
}

$PythonCommand = $null
$PythonPrefix = @()
foreach ($Candidate in $Candidates) {
    if ((Test-Path $Candidate.Command -PathType Leaf) -or (Get-Command $Candidate.Command -ErrorAction SilentlyContinue)) {
        if (Test-PythonCandidate -Command $Candidate.Command -PrefixArgs $Candidate.Args) {
            $PythonCommand = $Candidate.Command
            $PythonPrefix = $Candidate.Args
            break
        }
    }
}

if (-not $PythonCommand) {
    Write-Host '[ERROR] Python 3.11 or newer was not found.' -ForegroundColor Red
    Write-Host 'Install Python 3.11, 3.12, or 3.13, then run setup.bat again.' -ForegroundColor Yellow
    exit 1
}

$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating virtual environment with: $PythonCommand $($PythonPrefix -join ' ')" -ForegroundColor Green
    & $PythonCommand @PythonPrefix -m venv (Join-Path $ProjectRoot '.venv')
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not create the virtual environment.'
    }
}

if (-not (Test-Path $VenvPython)) {
    throw 'The virtual environment Python executable was not created.'
}

Write-Host '[1/3] Checking Python and pip...' -ForegroundColor Cyan
& $VenvPython --version
if ($LASTEXITCODE -ne 0) { throw 'The virtual environment Python could not start.' }
& $VenvPython -m pip --version
if ($LASTEXITCODE -ne 0) { throw 'pip is not available in the virtual environment.' }

Write-Host '[2/3] Installing required packages...' -ForegroundColor Cyan
& $VenvPython -m pip install -r (Join-Path $ProjectRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) {
    throw 'Package installation failed. Check your internet connection and run setup.bat again.'
}

$EnvExample = Join-Path $ProjectRoot '.env.example'
$EnvFile = Join-Path $ProjectRoot '.env'
if (-not (Test-Path $EnvFile) -and (Test-Path $EnvExample)) {
    Copy-Item $EnvExample $EnvFile
    Write-Host 'Created .env from .env.example.' -ForegroundColor Green
}

$Folders = @(
    'instance\uploads\general',
    'instance\uploads\original',
    'instance\uploads\processed',
    'instance\uploads\profiles',
    'instance\uploads\site',
    'instance\uploads\articles',
    'instance\uploads\videos',
    'instance\uploads\thumbnails',
    'instance\uploads\temporary',
    'instance\backups',
    'instance\storage\translations',
    'instance\storage\translation_cache',
    'instance\storage\exports',
    'instance\storage\imports',
    'instance\storage\logs',
    'instance\storage\temporary'
)
foreach ($Folder in $Folders) {
    New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot $Folder) | Out-Null
}

Write-Host '[3/3] Running project validation...' -ForegroundColor Cyan
& $VenvPython (Join-Path $ProjectRoot 'scripts\check_project.py')
if ($LASTEXITCODE -ne 0) {
    throw 'Project validation failed. Review the messages above.'
}

Write-Host ''
Write-Host 'SETUP COMPLETED SUCCESSFULLY.' -ForegroundColor Green
Write-Host 'Run start.bat to start the TOTTHO server.' -ForegroundColor Green
Write-Host 'The Admin URL and database are stored in the shared TOTTHO data folder under your Windows LocalAppData profile.' -ForegroundColor Yellow
Write-Host 'The initial Admin setup must be completed from localhost.' -ForegroundColor Yellow
exit 0
