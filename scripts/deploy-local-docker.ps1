Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

docker info | Out-Null
docker compose config | Out-Null
docker compose up -d --build --remove-orphans

$deadline = (Get-Date).AddMinutes(2)
do {
    $status = docker inspect --format "{{.State.Health.Status}}" unifi-threat-monitor 2>$null
    if ($status -eq "healthy") {
        docker compose ps
        exit 0
    }
    Start-Sleep -Seconds 5
} while ((Get-Date) -lt $deadline)

docker compose ps
docker compose logs --tail 80 unifi-threat-monitor
throw "unifi-threat-monitor did not become healthy within 2 minutes"
