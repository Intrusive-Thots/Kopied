<#
.SYNOPSIS
    Build pipeline for Kopied Desktop Edition (v4.1) PyInstaller bundle + Inno Setup installer.
.DESCRIPTION
    1. Verifies version alignment across src/kopied_core/version.py, installer/Kopied.iss, and build/version_info.txt.
    2. Runs the full unittest suite and fails closed if zero tests ran or any test failed.
    3. Scans repo/temp .log files for leaked test tokens (ghp_, AKIA).
    4. Builds dist\Kopied\KopiedCapture.exe and dist\Kopied\Kopied.exe via PyInstaller and verifies no UPX compression.
    5. Compiles dist\Kopied_Setup.exe via Inno Setup 6 and prints SHA-256 + signing guidance.
#>

[CmdletBinding()]
param(
    [string]$PythonExe = "C:\Users\Malcolm\AppData\Local\Programs\Python\Python312\python.exe",
    [string]$IsccExe = "C:\InnoSetup\ISCC.exe"
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VersionPyPath = Join-Path $RepoRoot "src\kopied_core\version.py"
$VersionInfoPath = Join-Path $RepoRoot "build\version_info.txt"
$SpecPath = Join-Path $RepoRoot "build\Kopied.spec"
$IssPath = Join-Path $RepoRoot "installer\Kopied.iss"
$TestsDir = Join-Path $RepoRoot "tests"
$DistAppDir = Join-Path $RepoRoot "dist\Kopied"
$SetupExePath = Join-Path $RepoRoot "dist\Kopied_Setup.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Python 3.12 executable not found at: $PythonExe"
}

Write-Host "[1/5] Verifying version consistency..." -ForegroundColor Cyan
$VersionCheckScript = @"
import ast, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(r'$RepoRoot') / 'src'))
from kopied_core import version as v

iss_text = pathlib.Path(r'$IssPath').read_text(encoding='utf-8')
m = re.search(r'^AppVersion\s*=\s*(.+)$', iss_text, re.MULTILINE)
if not m:
    raise SystemExit('AppVersion missing in Kopied.iss')
iss_ver = m.group(1).strip()
if iss_ver != v.__version__:
    raise SystemExit(f'Version mismatch: Kopied.iss={iss_ver} != version.py={v.__version__}')

vi_text = pathlib.Path(r'$VersionInfoPath').read_text(encoding='utf-8')
tree = ast.parse(vi_text)
expected_tuple = tuple(v.VERSION_TUPLE)
found = {}
for node in ast.walk(tree):
    if isinstance(node, ast.keyword) and node.arg in ('filevers', 'prodvers'):
        found[node.arg] = ast.literal_eval(node.value)
for key in ('filevers', 'prodvers'):
    if found.get(key) != expected_tuple:
        raise SystemExit(f'Version mismatch: version_info.txt {key}={found.get(key)} != {expected_tuple}')
print(f'Verified version {v.__version__} ({expected_tuple}) across version.py, Kopied.iss, and version_info.txt')
"@

& $PythonExe -c $VersionCheckScript
if ($LASTEXITCODE -ne 0) {
    throw "Version verification failed."
}

Write-Host "[2/5] Running full unit test suite (fail-closed on 0 tests)..." -ForegroundColor Cyan
Push-Location $RepoRoot
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $TestOutput = & $PythonExe -m unittest discover -s $TestsDir -v 2>&1
    $TestExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $PrevEap
    Pop-Location
}
$TestOutput | ForEach-Object { Write-Host $_ }
if ($TestExit -ne 0) {
    throw "Unit test suite failed with exit code $TestExit."
}
$JoinedOutput = ($TestOutput | Out-String)
if ($JoinedOutput -match "Ran\s+(\d+)\s+test") {
    $TestsRan = [int]$Matches[1]
} else {
    $TestsRan = 0
}
if ($TestsRan -le 0) {
    throw "Fail-closed: unit test suite reported testsRan=$TestsRan (expected > 0)."
}
Write-Host "Verified $TestsRan tests ran and passed." -ForegroundColor Green

Write-Host "[3/5] Scanning .log files for leaked test tokens (ghp_, AKIA)..." -ForegroundColor Cyan
$LogFiles = @()
$LogFiles += Get-ChildItem -Path $RepoRoot -Filter "*.log" -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch "\\(\.git|\.venv|dist|build\\Kopied)\\" }
if (Test-Path $env:TEMP) {
    $LogFiles += Get-ChildItem -Path $env:TEMP -Filter "*kopied*.log" -File -ErrorAction SilentlyContinue
}
$TokenPattern = "(ghp_|AKIA)"
foreach ($LogFile in $LogFiles) {
    $Hits = Select-String -Path $LogFile.FullName -Pattern $TokenPattern -AllMatches -ErrorAction SilentlyContinue
    if ($Hits) {
        throw "Potential leaked token detected in log file: $($LogFile.FullName)"
    }
}
Write-Host "Scanned $($LogFiles.Count) log file(s): zero leaked token patterns found." -ForegroundColor Green

Write-Host "[4/5] Building PyInstaller --onedir bundle..." -ForegroundColor Cyan
Push-Location (Join-Path $RepoRoot "build")
try {
    & $PythonExe -m PyInstaller --clean -y --distpath (Join-Path $RepoRoot "dist") --workpath (Join-Path $RepoRoot "build\_pyinstaller_work") $SpecPath
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

$CaptureExe = Join-Path $DistAppDir "KopiedCapture.exe"
$GuiExe = Join-Path $DistAppDir "Kopied.exe"
if (-not (Test-Path $CaptureExe)) { throw "Missing expected binary: $CaptureExe" }
if (-not (Test-Path $GuiExe)) { throw "Missing expected binary: $GuiExe" }

$UpxCheckScript = @"
import pathlib, sys
dist_dir = pathlib.Path(r'$DistAppDir')
markers = (b'UPX!', b'UPX0', b'UPX1')
for p in dist_dir.rglob('*'):
    if p.is_file() and p.suffix.lower() in ('.exe', '.dll', '.pyd'):
        head = p.read_bytes()[:4096]
        for m in markers:
            if m in head:
                raise SystemExit(f'UPX signature {m!r} found in {p}')
print('Verified dist\\Kopied binaries have no UPX compression.')
"@
& $PythonExe -c $UpxCheckScript
if ($LASTEXITCODE -ne 0) {
    throw "UPX verification failed."
}

Write-Host "[5/5] Compiling Inno Setup 6 installer..." -ForegroundColor Cyan
if (-not (Test-Path $IsccExe)) {
    throw "Inno Setup compiler not found at: $IsccExe"
}
& $IsccExe $IssPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE."
}
if (-not (Test-Path $SetupExePath)) {
    throw "Expected installer not produced: $SetupExePath"
}

$SetupHash = (Get-FileHash -Path $SetupExePath -Algorithm SHA256).Hash
Write-Host "Installer built: $SetupExePath" -ForegroundColor Green
Write-Host "SHA-256: $SetupHash" -ForegroundColor Green
Write-Host ""
Write-Host "Optional Authenticode Signing Guidance:" -ForegroundColor Yellow
Write-Host "  - Production: Use Azure Trusted Signing (TrustedSigningCli / signtool.exe with dlib) or an EV/OV code-signing certificate."
Write-Host "  - Local test signing: Sign with signtool.exe and trust only via Cert:\CurrentUser\TrustedPublisher (or Cert:\LocalMachine\TrustedPublisher)."
Write-Host "  - WARNING: NEVER install self-signed certificates in CurrentUser\Root."
