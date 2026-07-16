from dataclasses import dataclass
import os

from .assets import WatchedAsset, parse_watched_assets


def _int(name: str, default: int) -> int:
    value = int(os.getenv(name, default))
    if value < 1:
        raise ValueError(f"{name} must be positive")
    return value


def _csv(name: str) -> tuple[str, ...]:
    raw = os.getenv(name, "")
    return tuple(item.strip() for item in raw.replace("\n", ",").replace(";", ",").split(",") if item.strip())


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    db_path: str
    window: int
    firewall_threshold: int
    auth_threshold: int
    scan_threshold: int
    cooldown: int
    webhook_url: str
    webhook_token: str
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8080
    suspicious_ip_threshold: int = 5
    watched_assets: tuple[WatchedAsset, ...] = ()
    notify_min_severity: str = "critical"
    notify_dashboard_url: str = "http://localhost:8080"
    notify_generic_webhooks: tuple[str, ...] = ()
    notify_slack_webhooks: tuple[str, ...] = ()
    notify_teams_webhooks: tuple[str, ...] = ()
    notify_discord_webhooks: tuple[str, ...] = ()
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: tuple[str, ...] = ()
    smtp_tls: bool = True

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            host=os.getenv("SYSLOG_HOST", "0.0.0.0"),
            port=_int("SYSLOG_PORT", 5514),
            db_path=os.getenv("DB_PATH", "data/unifi-monitor.db"),
            window=_int("WINDOW_SECONDS", 300),
            firewall_threshold=_int("FIREWALL_BLOCK_THRESHOLD", 20),
            auth_threshold=_int("AUTH_FAILURE_THRESHOLD", 5),
            scan_threshold=_int("PORT_SCAN_THRESHOLD", 15),
            cooldown=_int("ALERT_COOLDOWN_SECONDS", 300),
            webhook_url=os.getenv("WEBHOOK_URL", "").strip(),
            webhook_token=os.getenv("WEBHOOK_BEARER_TOKEN", "").strip(),
            dashboard_host=os.getenv("DASHBOARD_HOST", "127.0.0.1"),
            dashboard_port=_int("DASHBOARD_PORT", 8080),
            suspicious_ip_threshold=_int("SUSPICIOUS_IP_THRESHOLD", 5),
            watched_assets=parse_watched_assets(os.getenv("WATCHED_ASSETS", "")),
            notify_min_severity=os.getenv("NOTIFY_MIN_SEVERITY", "critical").strip().lower(),
            notify_dashboard_url=os.getenv("NOTIFY_DASHBOARD_URL", "http://localhost:8080").strip().rstrip("/"),
            notify_generic_webhooks=(*_csv("NOTIFY_GENERIC_WEBHOOK_URLS"),
                                     *(_csv("WEBHOOK_URL") if os.getenv("WEBHOOK_URL") else ())),
            notify_slack_webhooks=_csv("SLACK_WEBHOOK_URLS"),
            notify_teams_webhooks=_csv("TEAMS_WEBHOOK_URLS"),
            notify_discord_webhooks=_csv("DISCORD_WEBHOOK_URLS"),
            smtp_host=os.getenv("SMTP_HOST", "").strip(),
            smtp_port=_int("SMTP_PORT", 587),
            smtp_username=os.getenv("SMTP_USERNAME", "").strip(),
            smtp_password=os.getenv("SMTP_PASSWORD", "").strip(),
            smtp_from=os.getenv("SMTP_FROM", "").strip(),
            smtp_to=_csv("SMTP_TO"),
            smtp_tls=_bool("SMTP_TLS", True),
        )
