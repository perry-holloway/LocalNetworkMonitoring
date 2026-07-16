import json
import logging
import smtplib
import urllib.request
from email.message import EmailMessage

from .config import Config

LOG = logging.getLogger("unifi-monitor.notifications")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def should_notify(alert: dict, config: Config) -> bool:
    min_rank = SEVERITY_RANK.get(config.notify_min_severity, 4)
    return SEVERITY_RANK.get(str(alert.get("severity", "")).lower(), 0) >= min_rank


def alert_url(alert: dict, config: Config) -> str:
    return f"{config.notify_dashboard_url}/?alert={alert.get('id', '')}" if config.notify_dashboard_url else ""


def alert_lines(alert: dict, config: Config) -> list[str]:
    details = alert.get("details", alert)
    evidence = details.get("evidence", {})
    lines = [
        f"{str(alert.get('severity', details.get('severity', 'alert'))).upper()} alert: {details.get('summary') or alert.get('kind')}",
        f"Source: {details.get('source_ip') or evidence.get('source_ip') or '-'}",
        f"Target: {evidence.get('target_asset') or evidence.get('destination_ip') or '-'}",
        f"Reason: {evidence.get('reason') or details.get('event_name') or alert.get('kind')}",
    ]
    url = alert_url(alert, config)
    if url:
        lines.append(f"Dashboard: {url}")
    return lines


def generic_payload(alert: dict, config: Config) -> dict:
    return {"alert": alert, "dashboard_url": alert_url(alert, config), "summary": "\n".join(alert_lines(alert, config))}


def slack_payload(alert: dict, config: Config) -> dict:
    details = alert.get("details", alert)
    evidence = details.get("evidence", {})
    return {
        "text": alert_lines(alert, config)[0],
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*{alert_lines(alert, config)[0]}*"}},
            {"type": "section", "fields": [
                {"type": "mrkdwn", "text": f"*Source:*\n{details.get('source_ip') or evidence.get('source_ip') or '-'}"},
                {"type": "mrkdwn", "text": f"*Target:*\n{evidence.get('target_asset') or evidence.get('destination_ip') or '-'}"},
                {"type": "mrkdwn", "text": f"*Reason:*\n{evidence.get('reason') or details.get('event_name') or alert.get('kind')}"},
                {"type": "mrkdwn", "text": f"*Severity:*\n{alert.get('severity', details.get('severity', '-'))}"},
            ]},
        ],
    }


def teams_payload(alert: dict, config: Config) -> dict:
    return {"text": "\n\n".join(alert_lines(alert, config))}


def discord_payload(alert: dict, config: Config) -> dict:
    details = alert.get("details", alert)
    evidence = details.get("evidence", {})
    return {
        "username": "UniFi Threat Monitor",
        "embeds": [{
            "title": details.get("summary") or alert.get("kind"),
            "description": f"Reason: {evidence.get('reason') or details.get('event_name') or alert.get('kind')}",
            "color": 15158332 if str(alert.get("severity", "")).lower() == "critical" else 16753920,
            "fields": [
                {"name": "Severity", "value": str(alert.get("severity", details.get("severity", "-"))), "inline": True},
                {"name": "Source", "value": str(details.get("source_ip") or evidence.get("source_ip") or "-"), "inline": True},
                {"name": "Target", "value": str(evidence.get("target_asset") or evidence.get("destination_ip") or "-"), "inline": True},
                {"name": "Dashboard", "value": alert_url(alert, config) or "-", "inline": False},
            ],
        }],
    }


def post_json(url: str, payload: dict, token: str = "") -> None:
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "unifi-threat-monitor/1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, body, headers, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status >= 300:
            raise RuntimeError(f"webhook returned HTTP {response.status}")


def send_email(alert: dict, config: Config) -> None:
    if not (config.smtp_host and config.smtp_from and config.smtp_to):
        return
    subject = alert_lines(alert, config)[0]
    message = EmailMessage()
    message["Subject"] = subject[:120]
    message["From"] = config.smtp_from
    message["To"] = ", ".join(config.smtp_to)
    message.set_content("\n".join(alert_lines(alert, config)))
    with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=10) as smtp:
        if config.smtp_tls:
            smtp.starttls()
        if config.smtp_username:
            smtp.login(config.smtp_username, config.smtp_password)
        smtp.send_message(message)


def notify(alert: dict, config: Config, bearer_token: str = "") -> None:
    if not should_notify(alert, config):
        return
    jobs = [
        *[(url, generic_payload(alert, config), bearer_token, "generic") for url in config.notify_generic_webhooks],
        *[(url, slack_payload(alert, config), "", "slack") for url in config.notify_slack_webhooks],
        *[(url, teams_payload(alert, config), "", "teams") for url in config.notify_teams_webhooks],
        *[(url, discord_payload(alert, config), "", "discord") for url in config.notify_discord_webhooks],
    ]
    for url, payload, token, provider in jobs:
        try:
            post_json(url, payload, token)
        except Exception as exc:
            LOG.error("%s notification failed: %s", provider, exc)
    try:
        send_email(alert, config)
    except Exception as exc:
        LOG.error("email notification failed: %s", exc)
