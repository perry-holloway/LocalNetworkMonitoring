import json
import threading
import tempfile
import unittest
import urllib.request
from unittest.mock import patch

from unifi_monitor.cef import parse
from unifi_monitor.assets import parse_watched_assets
from unifi_monitor.config import Config
from unifi_monitor.dashboard import make_server
from unifi_monitor.detector import Detector
from unifi_monitor.notifications import discord_payload, notify, slack_payload, teams_payload
from unifi_monitor.store import Store


def config(path: str, **changes) -> Config:
    values = dict(host="127.0.0.1", port=5514, db_path=path, window=300,
                  firewall_threshold=3, auth_threshold=3, scan_threshold=3,
                  cooldown=300, webhook_url="", webhook_token="")
    values.update(changes)
    return Config(**values)


class MonitorTests(unittest.TestCase):
    def test_parse_cef_with_syslog_prefix(self):
        event = parse("<134>Jul 16 host CEF:0|Ubiquiti|UniFi Network|9.3|42|Threat Detected|9|src=1.2.3.4 dpt=443 msg=Bad traffic seen")
        self.assertIsNotNone(event)
        self.assertEqual(event.name, "Threat Detected")
        self.assertEqual(event.fields["src"], "1.2.3.4")
        self.assertEqual(event.fields["msg"], "Bad traffic seen")

    def test_security_detection_alert(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|9.3|42|Threat Detected and Blocked|9|UNIFIcategory=Security src=1.2.3.4")
            store.add_event(event, "10.0.0.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            self.assertEqual(alerts[0].kind, "unifi_security_detection")
            self.assertEqual(alerts[0].severity, "critical")
            store.close()

    def test_port_scan_correlation_and_cooldown(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store, detector = Store(cfg.db_path), None
            detector = Detector(store, cfg)
            found = []
            for port in (22, 80, 443):
                event = parse(f"CEF:0|Ubiquiti|UniFi Network|9.3|7|Firewall event|3|src=5.6.7.8 dpt={port}")
                store.add_event(event, "10.0.0.1", 1000)
                found.extend(detector.inspect(event, 1000))
            self.assertEqual([a.kind for a in found], ["possible_port_scan"])
            store.close()

    def test_suspicious_external_ip_alert(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=8.8.8.8 dst=10.0.0.10 dpt=443")
            store.add_event(event, "10.0.0.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            suspicious = [a for a in alerts if a.kind == "suspicious_external_ip"]
            self.assertEqual(len(suspicious), 1)
            self.assertEqual(suspicious[0].source_ip, "8.8.8.8")
            self.assertEqual(suspicious[0].evidence["destination_port"], "443")
            store.close()

    def test_watched_asset_enriches_alert(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite", watched_assets=parse_watched_assets("10.0.0.10=Important Server:critical"))
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=8.8.8.8 dst=10.0.0.10 dpt=443")
            store.add_event(event, "10.0.0.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            suspicious = [a for a in alerts if a.kind == "suspicious_external_ip"][0]
            self.assertIn("Important Server", suspicious.summary)
            self.assertEqual(suspicious.severity, "critical")
            self.assertEqual(suspicious.evidence["target_asset"], "Important Server")
            self.assertEqual(suspicious.evidence["target_asset_sensitivity"], "critical")
            store.close()

    def test_watched_asset_prefers_exact_match_over_subnet(self):
        with tempfile.TemporaryDirectory() as folder:
            assets = parse_watched_assets("10.0.0.0/24=Internal LAN:normal;10.0.0.10=Important Server:high")
            cfg = config(folder + "/db.sqlite", watched_assets=assets)
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|6|UNIFIcategory=Security src=8.8.8.8 dst=10.0.0.10 dpt=443")
            store.add_event(event, "10.0.0.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            suspicious = [a for a in alerts if a.kind == "suspicious_external_ip"][0]
            self.assertEqual(suspicious.evidence["target_asset"], "Important Server")
            self.assertEqual(suspicious.evidence["target_asset_match"], "10.0.0.10")
            store.close()

    def test_private_ip_is_not_suspicious_external_ip(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=10.0.0.50 dpt=443")
            store.add_event(event, "10.0.0.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            self.assertNotIn("suspicious_external_ip", [a.kind for a in alerts])
            store.close()

    def test_alert_triage_status_persists(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            alert_id = store.add_alert("k", "kind", "high", {"summary": "Check me"}, 1000)
            updated = store.update_alert_status(alert_id, "acknowledged", "Blocked upstream", 1100)
            self.assertEqual(updated["status"], "acknowledged")
            self.assertEqual(updated["note"], "Blocked upstream")
            self.assertEqual(updated["updated_at"], 1100)
            snapshot = store.dashboard_snapshot()
            self.assertEqual(snapshot["alerts"][0]["id"], alert_id)
            self.assertEqual(snapshot["alerts"][0]["status"], "acknowledged")
            store.close()

    def test_alert_triage_api_updates_status(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            alert_id = store.add_alert("k", "kind", "high", {"summary": "Check me"}, 1000)
            server = make_server("127.0.0.1", 0, store)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                host, port = server.server_address
                body = json.dumps({"status": "resolved", "note": "Reviewed"}).encode()
                request = urllib.request.Request(
                    f"http://{host}:{port}/api/alerts/{alert_id}/status",
                    body,
                    {"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(request, timeout=3) as response:
                    payload = json.loads(response.read())
                self.assertEqual(payload["status"], "resolved")
                self.assertEqual(payload["note"], "Reviewed")
            finally:
                server.shutdown()
                server.server_close()
                store.close()

    def test_alert_timeline_includes_related_events_and_triage(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=8.8.8.8 dst=10.0.0.10 dpt=443 msg=Exploit blocked")
            store.add_event(event, "10.0.0.1", 1000)
            details = {"summary": "Suspicious external IP targeting the network: 8.8.8.8",
                       "source_ip": "8.8.8.8", "event_name": event.name,
                       "evidence": {"source_ip": "8.8.8.8", "destination_ip": "10.0.0.10",
                                    "destination_port": "443", "target_asset": "Important Server"}}
            alert_id = store.add_alert("k", "suspicious_external_ip", "critical", details, 1001)
            store.update_alert_status(alert_id, "acknowledged", "Investigating", 1010)
            timeline = store.alert_timeline(alert_id)
            self.assertIsNotNone(timeline)
            self.assertIn("related event", timeline["summary"])
            self.assertEqual(timeline["filters"]["source_ip"], "8.8.8.8")
            self.assertEqual([item["type"] for item in timeline["items"]], ["event", "alert", "triage"])
            self.assertEqual(timeline["items"][0]["destination_port"], 443)
            store.close()

    def test_alert_timeline_api_returns_items(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=8.8.8.8 dst=10.0.0.10 dpt=443")
            store.add_event(event, "10.0.0.1", 1000)
            alert_id = store.add_alert("k", "kind", "critical", {"summary": "Check me", "source_ip": "8.8.8.8",
                                                                  "evidence": {"destination_ip": "10.0.0.10"}}, 1001)
            server = make_server("127.0.0.1", 0, store)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                host, port = server.server_address
                with urllib.request.urlopen(f"http://{host}:{port}/api/alerts/{alert_id}/timeline", timeout=3) as response:
                    payload = json.loads(response.read())
                self.assertEqual(payload["alert"]["id"], alert_id)
                self.assertGreaterEqual(len(payload["items"]), 2)
            finally:
                server.shutdown()
                server.server_close()
                store.close()

    def test_notification_payloads_include_alert_context(self):
        cfg = config("/tmp/db.sqlite", notify_dashboard_url="http://monitor.local")
        alert = {"id": 42, "kind": "suspicious_external_ip", "severity": "critical",
                 "details": {"summary": "Suspicious external IP targeting Important Server",
                             "source_ip": "8.8.8.8", "event_name": "Threat Detected",
                             "evidence": {"target_asset": "Important Server", "reason": "UniFi security detection"}}}
        self.assertIn("Suspicious external IP", slack_payload(alert, cfg)["text"])
        self.assertIn("Important Server", teams_payload(alert, cfg)["text"])
        self.assertEqual(discord_payload(alert, cfg)["embeds"][0]["fields"][0]["value"], "critical")

    def test_notify_fans_out_to_configured_destinations(self):
        cfg = config(
            "/tmp/db.sqlite",
            notify_min_severity="high",
            notify_dashboard_url="http://monitor.local",
            notify_generic_webhooks=("https://example.invalid/generic",),
            notify_slack_webhooks=("https://example.invalid/slack",),
            notify_teams_webhooks=("https://example.invalid/teams",),
            notify_discord_webhooks=("https://example.invalid/discord",),
            smtp_host="smtp.example.invalid",
            smtp_from="alerts@example.invalid",
            smtp_to=("you@example.invalid",),
        )
        alert = {"id": 7, "kind": "kind", "severity": "critical", "details": {"summary": "Check me", "evidence": {}}}
        with patch("unifi_monitor.notifications.post_json") as post_json, \
                patch("unifi_monitor.notifications.send_email") as send_email:
            notify(alert, cfg, "token")
        self.assertEqual(post_json.call_count, 4)
        send_email.assert_called_once()

    def test_notify_skips_below_minimum_severity(self):
        cfg = config("/tmp/db.sqlite", notify_min_severity="critical",
                     notify_generic_webhooks=("https://example.invalid/generic",))
        alert = {"id": 7, "kind": "kind", "severity": "medium", "details": {"summary": "Check me", "evidence": {}}}
        with patch("unifi_monitor.notifications.post_json") as post_json:
            notify(alert, cfg)
        post_json.assert_not_called()


if __name__ == "__main__":
    unittest.main()
