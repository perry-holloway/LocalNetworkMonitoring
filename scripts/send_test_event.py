import os
import socket
import time
from pathlib import Path


def read_env_value(name: str) -> str:
    env_file = Path(".env")
    if not env_file.exists():
        return ""
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() == name:
            return value.strip().strip('"').strip("'")
    return ""


def first_exact_watched_asset() -> str:
    watched_assets = os.getenv("WATCHED_ASSETS") or read_env_value("WATCHED_ASSETS")
    for entry in watched_assets.split(";"):
        address = entry.split("=", 1)[0].strip()
        if address and "/" not in address:
            return address
    return ""


source_ip = f"8.8.4.{int(time.time()) % 200 + 1}"
target_ip = os.getenv("TEST_TARGET_IP") or first_exact_watched_asset() or "10.0.0.10"
syslog_host = os.getenv("TEST_SYSLOG_HOST") or read_env_value("TEST_SYSLOG_HOST") or "127.0.0.1"
syslog_port = int(os.getenv("TEST_SYSLOG_PORT") or read_env_value("TEST_SYSLOG_PORT") or "5514")
message = ("<134>CEF:0|Ubiquiti|UniFi Network|9.3.33|9001|Threat Detected and Blocked|9|"
           f"UNIFIcategory=Security UNIFIsubCategory=Intrusion Prevention src={source_ip} "
           f"dst={target_ip} dpt=443 msg=Test IDS event targeting watched asset")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(message.encode(), (syslog_host, syslog_port))
print(f"Sent test CEF event from {source_ip} to {target_ip} on udp://{syslog_host}:{syslog_port}")
