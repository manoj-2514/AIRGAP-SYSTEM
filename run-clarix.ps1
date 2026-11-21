param([switch]$NewToken)

$ErrorActionPreference = 'Stop'

$projectRoot = $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'clarix-backend'
$frontendRoot = Join-Path $projectRoot 'frontend'
if (-not (Test-Path -LiteralPath $backendRoot -PathType Container)) { throw "Backend folder not found: $backendRoot" }
if (-not (Test-Path -LiteralPath $frontendRoot -PathType Container)) { throw "Frontend folder not found: $frontendRoot" }

$venvPython = Join-Path $backendRoot '.venv\Scripts\python.exe'
if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
    $pythonPath = (Resolve-Path -LiteralPath $venvPython).Path
}
else {
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if (-not $pythonCommand) { throw 'Python was not found. Install Python separately, then rerun this script.' }
    $pythonPath = $pythonCommand.Source
    Write-Warning "Backend virtual environment not found at '$venvPython'. Create it and install the backend dependencies with:`n  cd `"$backendRoot`"`n  python -m venv .venv`n  .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
}

$pythonVersion = & $pythonPath -c 'import sys; print(sys.executable)'
if ($LASTEXITCODE -ne 0) { throw "Could not start the selected Python interpreter: $pythonPath" }
Write-Host "Using Python: $pythonVersion"

# The launcher uses the stdlib HTTP adapter. psutil is required by backend telemetry;
# FastAPI and Uvicorn are not needed by this adapter.
& $pythonPath -c 'import psutil' 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Required Python package 'psutil' is missing from: $pythonVersion" -ForegroundColor Red
    Write-Host "Install the backend requirements with this interpreter:`n  `"$pythonPath`" -m pip install -r `"$(Join-Path $backendRoot 'requirements.txt')`"" -ForegroundColor Yellow
    exit 1
}

$env:CLARIX_HOST = '127.0.0.1'
$env:CLARIX_PORT = '8000'
$env:CLARIX_FRONTEND_DIR = $frontendRoot
if (-not $env:CLARIX_DATA_DIR) { $env:CLARIX_DATA_DIR = Join-Path $env:LOCALAPPDATA 'ClarixAI\data' }
if (-not $env:CLARIX_OLLAMA_URL) { $env:CLARIX_OLLAMA_URL = 'http://127.0.0.1:11434' }
if (-not $env:CLARIX_DEFAULT_MODEL) { $env:CLARIX_DEFAULT_MODEL = 'llama3' }
if (-not $env:CLARIX_EMBED_MODEL) { $env:CLARIX_EMBED_MODEL = 'nomic-embed-text' }

$secretDirectory = Join-Path $projectRoot '.clarix-secrets'
$secretFile = Join-Path $secretDirectory 'admin-token.dpapi'
$legacySecretFile = Join-Path $env:LOCALAPPDATA 'ClarixAI\admin-token.dpapi'

function Set-PrivateAcl([string]$Path, [bool]$Directory) {
    try {
        $icacls = Get-Command icacls.exe -ErrorAction Stop
        $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $grant = if ($Directory) { "*${currentSid}:(OI)(CI)F" } else { "*${currentSid}:F" }

        # Reset inherited/default ACLs, remove inheritance, then grant only this user.
        # Pass the path as one argument so directories with spaces work normally.
        & $icacls.Source $Path '/reset' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /reset returned $LASTEXITCODE" }
        & $icacls.Source $Path '/inheritance:r' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /inheritance:r returned $LASTEXITCODE" }
        & $icacls.Source $Path '/grant:r' $grant 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls /grant:r returned $LASTEXITCODE" }
    }
    catch {
        Write-Warning "Could not restrict permissions on '$Path' with icacls: $($_.Exception.Message). The token remains DPAPI-protected for this Windows account; continuing launcher startup."
    }
}

New-Item -ItemType Directory -Path $secretDirectory -Force | Out-Null
Set-PrivateAcl -Path $secretDirectory -Directory $true

if ($NewToken -or -not $env:CLARIX_ADMIN_TOKENS) {
    if (-not $NewToken -and -not (Test-Path -LiteralPath $secretFile -PathType Leaf) -and (Test-Path -LiteralPath $legacySecretFile -PathType Leaf)) {
        # Preserve the existing DPAPI-protected token when moving it into the ignored project secret folder.
        Set-Content -LiteralPath $secretFile -Value (Get-Content -LiteralPath $legacySecretFile -Raw).Trim() -Encoding ASCII
    }

    if ($NewToken -or -not (Test-Path -LiteralPath $secretFile -PathType Leaf)) {
        $bytes = New-Object byte[] 32
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
        $adminToken = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $secureToken = ConvertTo-SecureString -String $adminToken -AsPlainText -Force
        $encryptedToken = ConvertFrom-SecureString -SecureString $secureToken
        Set-Content -LiteralPath $secretFile -Value $encryptedToken -Encoding ASCII
        Write-Host "New admin bearer token (shown once; copy it now): $adminToken" -ForegroundColor Yellow
    }
    else {
        $secureToken = ConvertTo-SecureString -String (Get-Content -LiteralPath $secretFile -Raw).Trim()
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
        try { $adminToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    }
    $env:CLARIX_ADMIN_TOKENS = "admin:$adminToken"
}
else {
    Write-Host 'Using CLARIX_ADMIN_TOKENS from the current PowerShell environment.'
}
if (Test-Path -LiteralPath $secretFile -PathType Leaf) { Set-PrivateAcl -Path $secretFile -Directory $false }

Write-Host "Launcher token file: $secretFile"
Write-Host 'Clarix frontend and API: http://127.0.0.1:8000/'
Write-Host 'Use the admin bearer token on login.html. Press Ctrl+C to stop the server.'
Push-Location $backendRoot
try {
    & $pythonPath -m clarix --server stdlib
    if ($LASTEXITCODE -ne 0) { throw "Clarix exited with code $LASTEXITCODE" }
}
finally { Pop-Location }
