from dataclasses import asdict, dataclass
import ipaddress
import time

from .assets import match_watched_asset
from .cef import Event
from .config import Config
from .store import Store


@dataclass(frozen=True)
class Alert:
    kind: str
    severity: str
    summary: str
    source_ip: str | None
    event_name: str
    evidence: dict
    id: int | None = None
    created_at: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class Detector:
    def __init__(self, store: Store, config: Config):
        self.store, self.config = store, config

    def _enrich_for_asset(self, evidence: dict, summary: str, severity: str, dst: str | None) -> tuple[str, str, dict]:
        asset = match_watched_asset(dst, self.config.watched_assets)
        if not asset:
            return summary, severity, evidence
        updated = dict(evidence)
        updated.update({
            "target_asset": asset.name,
            "target_asset_match": asset.match_value,
            "target_asset_sensitivity": asset.sensitivity,
        })
        if asset.sensitivity == "critical":
            severity = "critical"
        elif asset.sensitivity == "high" and severity in {"low", "medium"}:
            severity = "high"
        return f"{summary} targeting {asset.name}", severity, updated

    def inspect(self, event: Event, now: int | None = None) -> list[Alert]:
        now = now or int(time.time())
        f = event.fields
        src = f.get("src") or f.get("UNIFIsourceIp")
        dst = f.get("dst") or f.get("UNIFIdestinationIp")
        text = " ".join((event.name, f.get("UNIFIcategory", ""), f.get("UNIFIsubCategory", ""), f.get("msg", ""))).lower()
        candidates: list[tuple[str, str, str, dict]] = []
        if any(term in text for term in ("threat detected", "intrusion prevention", "security detection", "honeypot triggered")):
            candidates.append(("unifi_security_detection", "critical" if event.severity >= 8 else "high", "UniFi reported a security detection", {"cef_severity": event.severity}))
        elif event.severity >= 8:
            candidates.append(("high_severity_event", "high", "UniFi reported a high-severity event", {"cef_severity": event.severity}))

        if src:
            since = now - self.config.window
            try:
                external_source = ipaddress.ip_address(src).is_global
            except ValueError:
                external_source = False
            high_confidence_terms = ("threat detected", "intrusion prevention", "security detection", "honeypot triggered")
            inbound_probe_terms = ("blocked by firewall", "firewall block", "deny", "inbound", "wan local", "wan in")
            security_signal = any(x in text for x in high_confidence_terms + inbound_probe_terms)
            if external_source and security_signal:
                attempt_count = self.store.count_like(src, since, high_confidence_terms + inbound_probe_terms)
                high_confidence = any(x in text for x in high_confidence_terms)
                if high_confidence or attempt_count >= self.config.suspicious_ip_threshold:
                    candidates.append((
                        "suspicious_external_ip",
                        "critical" if high_confidence and event.severity >= 8 else "high",
                        f"Suspicious external IP targeting the network: {src}",
                        {"source_ip": src, "destination_ip": dst,
                         "destination_port": f.get("dpt") or f.get("UNIFIdestinationPort"),
                         "attempt_count": attempt_count, "window_seconds": self.config.window,
                         "reason": "UniFi security detection" if high_confidence else "Repeated inbound security events"},
                    ))
            if any(x in text for x in ("blocked by firewall", "firewall block", "deny")):
                count = self.store.count_like(src, since, ("blocked by firewall", "firewall block", "deny"))
                if count >= self.config.firewall_threshold:
                    candidates.append(("firewall_block_burst", "medium", f"Repeated firewall blocks from {src}", {"count": count, "window_seconds": self.config.window}))
            if any(x in text for x in ("login failed", "authentication failed", "invalid password", "failed login")):
                count = self.store.count_like(src, since, ("login failed", "authentication failed", "invalid password", "failed login"))
                if count >= self.config.auth_threshold:
                    candidates.append(("authentication_burst", "high", f"Repeated authentication failures from {src}", {"count": count, "window_seconds": self.config.window}))
            ports = self.store.distinct_ports(src, since)
            if ports >= self.config.scan_threshold:
                candidates.append(("possible_port_scan", "high", f"Possible port scan from {src}", {"distinct_ports": ports, "window_seconds": self.config.window}))

        alerts = []
        for kind, severity, summary, evidence in candidates:
            summary, severity, evidence = self._enrich_for_asset(evidence, summary, severity, dst)
            key = f"{kind}:{src or event.event_id}"
            if self.store.alert_allowed(key, now - self.config.cooldown):
                alert = Alert(kind, severity, summary, src, event.name, evidence)
                alert_id = self.store.add_alert(key, kind, severity, alert.to_dict(), now)
                alert = Alert(kind, severity, summary, src, event.name, evidence, alert_id, now)
                alerts.append(alert)
        return alerts
