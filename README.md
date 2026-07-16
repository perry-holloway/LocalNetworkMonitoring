# UniFi Threat Monitor

A small, dependency-free Python service that receives UniFi CEF/syslog events,
stores them in SQLite, detects suspicious patterns, and optionally sends JSON
alerts to a webhook.

## What it detects

- UniFi IDS/IPS detections and honeypot events
- High-severity CEF events
- Repeated firewall blocks from one source
- Authentication/admin-login failure bursts
- Multi-port scan behavior from one source
- Public source IPs tied to UniFi security detections or repeated inbound blocks

Alerts can be triaged from the dashboard as open, acknowledged, or resolved,
with a short note retained in SQLite.

Important devices and subnets can be labeled as watched assets so alerts show
which local target was hit and raise severity for critical systems.

This complements, rather than replaces, UniFi IDS/IPS. It does not inspect packet
payloads. Detailed traffic-flow collection requires a separate IPFIX collector
and is not available on every Dream Machine model.

## Quick start

1. Copy `.env.example` to `.env` and adjust thresholds if desired.
2. Start the collector:

   ```powershell
   docker compose up -d --build
   ```

   Or run it directly with Python 3.11+:

   ```powershell
   python -m unifi_monitor
   ```

3. In UniFi Network, open **Integration > System Logging / SIEM**, choose a SIEM
   server, select at least **Security** and **System**, set the server to this
   computer's LAN IP, and use UDP port `5514`.

4. Watch alerts:

   ```powershell
   docker compose logs -f
   ```

5. Open the local dashboard at `http://localhost:8080`.

Events and alerts are retained in `data/unifi-monitor.db`. Test locally with:

```powershell
python scripts/send_test_event.py
```

## Docker

The Docker Compose setup runs the collector and dashboard in one container:

- UDP syslog listener: `5514/udp`
- local dashboard: `http://localhost:8080`
- persistent SQLite data: `./data/unifi-monitor.db`

Useful commands:

```powershell
docker compose up -d --build
docker compose logs -f
docker compose ps
docker compose down
```

If the Python version of the monitor is already running on this machine, stop it
before starting Docker. Only one process can bind UDP `5514` and TCP `8080` at a
time.

## GitHub Automation

This repository includes two GitHub Actions workflows:

- `.github/workflows/ci.yml` runs the unit tests and verifies the Docker image
  builds on pull requests and pushes to `main`.
- `.github/workflows/deploy-local-docker.yml` recreates the Docker container
  after a merge to `main`.

The local deploy workflow requires a GitHub self-hosted runner installed on this
same Windows device with Docker Desktop available. GitHub-hosted runners can
build images, but they cannot create containers on your computer.

After the self-hosted runner is online for the GitHub repository, every push or
merge to `main` runs:

```powershell
docker compose up -d --build --remove-orphans
```

That rebuilds the image from the merged code and recreates the
`unifi-threat-monitor` container.

To initialize and push this folder to GitHub from normal PowerShell:

```powershell
.\scripts\bootstrap-github.ps1 -RepositoryFullName "perry-holloway/LocalNetworkMonitoring"
```

If the repository does not already exist, install GitHub CLI, run
`gh auth login`, and rerun the command. The script can then create a private
GitHub repo and push the code.

For the local Docker deploy workflow, install a GitHub self-hosted runner on
this same Windows device from the repository's **Settings > Actions > Runners**
page. The runner must be online under your Windows user account so it can access
Docker Desktop.

## Configuration

Environment variables can be placed in `.env` when using Docker Compose.

| Variable | Default | Meaning |
|---|---:|---|
| `SYSLOG_HOST` | `0.0.0.0` | UDP listen address |
| `SYSLOG_PORT` | `5514` | UDP listen port |
| `DB_PATH` | `data/unifi-monitor.db` | SQLite database path |
| `WINDOW_SECONDS` | `300` | Correlation window |
| `FIREWALL_BLOCK_THRESHOLD` | `20` | Blocks/source/window before alerting |
| `AUTH_FAILURE_THRESHOLD` | `5` | Failures/source/window before alerting |
| `PORT_SCAN_THRESHOLD` | `15` | Distinct destination ports/source/window |
| `SUSPICIOUS_IP_THRESHOLD` | `5` | Inbound security events/public source/window |
| `WEBHOOK_URL` | empty | Optional HTTPS endpoint receiving alert JSON |
| `WEBHOOK_BEARER_TOKEN` | empty | Optional Authorization bearer token |
| `ALERT_COOLDOWN_SECONDS` | `300` | Duplicate-alert suppression period |
| `WATCHED_ASSETS` | empty | Semicolon-delimited `address=name[:sensitivity]` labels |

Example watched assets:

```powershell
WATCHED_ASSETS=10.0.0.10=Important Server:critical;10.0.0.0/24=Internal LAN:normal
```

Sensitivity can be `normal`, `high`, or `critical`. Exact IP entries take
priority over broader subnet entries.

Keep real hostnames, device names, public webhook URLs, and bearer tokens in
your local `.env` only. The `.env` and `data/` paths are intentionally ignored
so live configuration and alert history do not get committed.

Keep UDP 5514 reachable only from the UDM. Syslog UDP is unencrypted, so do not
expose it to the internet. For production, forward it over a trusted LAN/VPN or
place a TLS-capable syslog relay in front of this service.

## Verify

```powershell
python -m unittest discover -s tests -v
```
