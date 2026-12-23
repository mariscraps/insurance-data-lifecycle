$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot
$pythonPath = Join-Path $projectRoot ".venv\Scripts\python.exe"
$logDirectory = Join-Path $projectRoot "data\logs"
$appProcess = $null

function Stop-AppProcess {
    if ($script:appProcess -and -not $script:appProcess.HasExited) {
        Stop-Process -Id $script:appProcess.Id
        $script:appProcess.WaitForExit()
    }
}

try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker was not found. Install Docker Desktop, start it, and run this command again."
    }

    Write-Host "Checking Docker Desktop..."
    & docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        $dockerDesktop = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
        if (-not (Test-Path $dockerDesktop)) {
            throw "Docker Engine is unavailable and Docker Desktop was not found. Install Docker Desktop and retry."
        }

        Write-Host "Starting Docker Desktop..."
        Start-Process -FilePath $dockerDesktop
        $dockerReady = $false
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            Start-Sleep -Seconds 2
            & docker info *> $null
            if ($LASTEXITCODE -eq 0) {
                $dockerReady = $true
                break
            }
        }
        if (-not $dockerReady) {
            throw "Docker Engine did not become ready within 120 seconds. Check Docker Desktop and retry."
        }
    }

    Write-Host "Starting MongoDB..."
    & docker compose up -d mongodb
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose could not start MongoDB."
    }

    $mongoReady = $false
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        & docker compose exec -T mongodb mongosh --quiet --eval "db.adminCommand('ping').ok" *> $null
        if ($LASTEXITCODE -eq 0) {
            $mongoReady = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if (-not $mongoReady) {
        throw "MongoDB did not respond within 90 seconds. Check Docker Desktop and run: docker compose logs mongodb"
    }

    if (-not (Test-Path $pythonPath)) {
        $pythonLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($pythonLauncher) {
            & $pythonLauncher.Source -3 -m venv .venv
        } else {
            $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
            if (-not $pythonCommand) {
                throw "Python 3 was not found. Install Python 3 and enable the option to add it to PATH."
            }
            & $pythonCommand.Source -m venv .venv
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create the Python virtual environment."
        }
    }

    Write-Host "Checking and installing Python dependencies..."
    & $pythonPath -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        throw "Could not install dependencies from requirements.txt."
    }

    New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
    $stdoutLog = Join-Path $logDirectory "web.stdout.log"
    $stderrLog = Join-Path $logDirectory "web.stderr.log"
    $appProcess = Start-Process -FilePath $pythonPath `
        -ArgumentList @("-m", "flask", "--app", "app", "run", "--host", "127.0.0.1", "--port", "5000") `
        -WorkingDirectory $projectRoot -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru

    $webReady = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ($appProcess.HasExited) {
            throw "Flask exited during startup. Check the log: $stderrLog"
        }
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:5000/login" -TimeoutSec 2
            if ($response.StatusCode -eq 200) {
                $webReady = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $webReady) {
        throw "The web application did not respond. Check the log: $stderrLog"
    }

    Write-Host "The application is ready: http://127.0.0.1:5000/login"
    Write-Host "Press Ctrl+C to stop the web application. MongoDB will keep running."
    Start-Process "http://127.0.0.1:5000/login"

    while (-not $appProcess.HasExited) {
        Start-Sleep -Seconds 1
    }
    if ($appProcess.ExitCode -ne 0) {
        throw "Flask exited with code $($appProcess.ExitCode). Check the log: $stderrLog"
    }
} finally {
    Stop-AppProcess
}
