<#
.SYNOPSIS
  Starts ShieldForge locally: Docker stack + web app, then opens http://localhost:3000.

.DESCRIPTION
  Safe to run every time. On the first run it also creates .env with random secrets, creates the Admin,
  demo Developer and demo Auditor accounts (passwords are printed ONCE, save them), and installs the
  frontend packages.

  Easiest: double-click start.cmd, or run .\start.cmd in a terminal.
    .\start.cmd            start everything and open the browser
    .\start.cmd -Stop      stop the Docker stack (data is kept)
    .\start.cmd -NoBrowser start without opening the browser
#>
param(
    [switch]$Stop,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Frontend = Join-Path $Root 'frontend'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg) { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg) { Write-Host "    $msg" -ForegroundColor Yellow }
function Stop-WithError($msg) { Write-Host "`nERROR: $msg" -ForegroundColor Red; exit 1 }

function New-Secret([int]$bytes = 32) {
    $buf = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buf); $rng.Dispose()
    return -join ($buf | ForEach-Object { $_.ToString('x2') })
}

# Copies .env.example to .env with random secrets. Returns the generated admin email and password.
function New-LocalEnv([string]$ExamplePath, [string]$EnvPath) {
    $adminPassword = 'Sf-' + (New-Secret 12)
    $values = @{
        'DJANGO_SECRET_KEY' = (New-Secret 32)
        'POSTGRES_PASSWORD' = (New-Secret 24)
        'ZAP_API_KEY'       = (New-Secret 24)
        'ADMIN_PASSWORD'    = $adminPassword
        'ADMIN_EMAIL'       = 'admin@shieldforge.local'
    }
    $adminEmail = ''
    $lines = foreach ($line in (Get-Content -LiteralPath $ExamplePath)) {
        if ($line -match '^([A-Z_]+)=(.*)$') {
            $key = $Matches[1]
            if ($values.ContainsKey($key)) { $line = "$key=$($values[$key])" }
            if ($key -eq 'ADMIN_EMAIL') { $adminEmail = ($line -split '=', 2)[1] }
        }
        $line
    }
    # docker compose wants UTF-8 without a BOM; every value here is ASCII.
    [System.IO.File]::WriteAllLines($EnvPath, [string[]]$lines, (New-Object System.Text.ASCIIEncoding))
    return @{ Email = $adminEmail; Password = $adminPassword }
}

function Test-Port([int]$port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $port); return $true } catch { return $false } finally { $client.Dispose() }
}

function Wait-Until([scriptblock]$check, [int]$seconds, [string]$what) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $check) { return }
        Start-Sleep -Seconds 3
    }
    Stop-WithError "$what did not come up within $seconds seconds."
}

# Windows PowerShell 5.1 turns a native command's redirected stderr into errors, which 'Stop' would make fatal.
function Invoke-Native([scriptblock]$cmd) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $cmd } finally { $ErrorActionPreference = $old }
}

function Test-DockerRunning {
    Invoke-Native { & docker info *> $null }
    return ($LASTEXITCODE -eq 0)
}

function Test-ApiHealthy {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 'http://127.0.0.1:8000/api/v1/health/'
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

# Dot-sourcing (". .\start.ps1") only loads the functions above, for testing.
if ($MyInvocation.InvocationName -eq '.') { return }

Set-Location $Root

# 1. Docker
Write-Step 'Checking Docker'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Stop-WithError 'Docker is not installed. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and run this again.'
}
if (-not (Test-DockerRunning)) {
    $desktop = @("$env:ProgramFiles\Docker\Docker\Docker Desktop.exe", "$env:LOCALAPPDATA\Docker\Docker Desktop.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $desktop) { Stop-WithError 'Docker is not running. Start Docker Desktop, wait until it says "Engine running", then run this again.' }
    Write-Warn2 'Docker Desktop is not running; starting it (this can take a minute)...'
    Start-Process -FilePath $desktop
    Wait-Until { Test-DockerRunning } 180 'Docker'
}
Write-Ok 'Docker is running.'

if ($Stop) {
    Write-Step 'Stopping the ShieldForge stack (your data is kept)'
    & docker compose stop
    Write-Ok 'Stopped. Close the "ShieldForge web app" window to stop the web app.'
    exit 0
}

# 2. .env
$firstRun = $false
$admin = $null
if (-not (Test-Path (Join-Path $Root '.env'))) {
    Write-Step 'First run: creating .env with random secrets'
    $admin = New-LocalEnv (Join-Path $Root '.env.example') (Join-Path $Root '.env')
    $firstRun = $true
    Write-Ok '.env created (it is git-ignored; never commit it).'
}

# 3. Backend stack
Write-Step 'Starting the Docker stack (the first build takes several minutes)'
& docker compose up -d --build
if ($LASTEXITCODE -ne 0) { Stop-WithError 'docker compose up failed; see the messages above.' }
Write-Step 'Waiting for the API'
Wait-Until { Test-ApiHealthy } 300 'The API'
Write-Ok 'API is up on http://127.0.0.1:8000'

# 4. Accounts (idempotent: only missing accounts are created, and only new passwords are printed)
Write-Step 'Checking accounts'
$out = Invoke-Native { & docker compose exec -T backend python manage.py bootstrap --demo 2>&1 } | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { Write-Host "    $_" }; Stop-WithError 'Creating the accounts failed.' }
$created = @($out | Where-Object { $_ -match 'shown once' })
$adminLine = $out | Where-Object { $_ -match '^Admin (.+) created\.$' } | Select-Object -First 1
if ($admin) {
    $created = @("$($admin.Email) / $($admin.Password)   (Admin, shown once)") + $created
} elseif ($adminLine) {
    $created = @("$($adminLine -replace '^Admin (.+) created\.$', '$1')   (Admin; password = ADMIN_PASSWORD in .env)") + $created
}
if ($created.Count) {
    Write-Host "`n    NEW ACCOUNTS - save these passwords now, they are not shown again:" -ForegroundColor Yellow
    $created | ForEach-Object { Write-Host "      $_" -ForegroundColor Yellow }
} else {
    Write-Ok 'Accounts already exist.'
}

# 5. Web app
Write-Step 'Starting the web app'
if (Test-Port 3000) {
    Write-Ok 'Something is already running on port 3000; assuming it is the web app.'
} else {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        Stop-WithError 'Node.js is not installed. Install the LTS version from https://nodejs.org/ and run this again.'
    }
    if (-not (Test-Path (Join-Path $Frontend 'node_modules'))) {
        Write-Ok 'Installing frontend packages (first run only)...'
        Push-Location $Frontend
        try { & npm ci; if ($LASTEXITCODE -ne 0) { Stop-WithError 'npm ci failed; see the messages above.' } } finally { Pop-Location }
    }
    # Its own window, so closing it stops the web app and its log stays visible.
    Start-Process powershell -WorkingDirectory $Frontend -ArgumentList @(
        '-NoExit', '-Command', "`$Host.UI.RawUI.WindowTitle = 'ShieldForge web app'; npm run dev")
    Wait-Until { Test-Port 3000 } 120 'The web app'
}
Write-Ok 'Web app is up on http://localhost:3000'
Write-Ok 'Alert emails (Mailpit test inbox): http://localhost:8025'

if ($firstRun) {
    Write-Host "`n    Demo target: register a project with URL http://demo-target:5000 (it is allowlisted as a lab target)."
}
Write-Host "`nShieldForge is running. Stop it with: .\start.cmd -Stop`n" -ForegroundColor Green
if (-not $NoBrowser) { Start-Process 'http://localhost:3000' }
