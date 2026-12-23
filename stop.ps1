$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker was not found. Install Docker Desktop to stop MongoDB."
}

& docker compose stop mongodb
if ($LASTEXITCODE -ne 0) {
    throw "Could not stop MongoDB. Check Docker Desktop."
}
Write-Host "MongoDB is stopped. Data remains in the mongodb_data Docker volume."
