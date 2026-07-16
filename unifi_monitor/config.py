from dataclasses import dataclass
import os

from .assets import WatchedAsset, parse_watched_assets


def _int(name: str, default: int) -> int:
    value = int(os.getenv(name, default))
    if value < 1:
        raise ValueError(f"{name} must be positive")
    return value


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
        )
