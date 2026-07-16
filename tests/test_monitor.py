import tempfile
import unittest

from unifi_monitor.cef import parse
from unifi_monitor.config import Config
from unifi_monitor.detector import Detector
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
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=8.8.8.8 dst=192.168.1.20 dpt=443")
            store.add_event(event, "192.168.1.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            suspicious = [a for a in alerts if a.kind == "suspicious_external_ip"]
            self.assertEqual(len(suspicious), 1)
            self.assertEqual(suspicious[0].source_ip, "8.8.8.8")
            self.assertEqual(suspicious[0].evidence["destination_port"], "443")
            store.close()

    def test_private_ip_is_not_suspicious_external_ip(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = config(folder + "/db.sqlite")
            store = Store(cfg.db_path)
            event = parse("CEF:0|Ubiquiti|UniFi Network|10.4|900|Threat Detected and Blocked|9|UNIFIcategory=Security src=192.168.1.50 dpt=443")
            store.add_event(event, "192.168.1.1", 1000)
            alerts = Detector(store, cfg).inspect(event, 1000)
            self.assertNotIn("suspicious_external_ip", [a.kind for a in alerts])
            store.close()


if __name__ == "__main__":
    unittest.main()
