import socket
import time

source_ip = f"8.8.4.{int(time.time()) % 200 + 1}"
target_ip = "192.168.1.20"
message = ("<134>CEF:0|Ubiquiti|UniFi Network|9.3.33|9001|Threat Detected and Blocked|9|"
           f"UNIFIcategory=Security UNIFIsubCategory=Intrusion Prevention src={source_ip} "
           f"dst={target_ip} dpt=443 msg=Test IDS event targeting watched asset")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(message.encode(), ("127.0.0.1", 5514))
print(f"Sent test CEF event from {source_ip} to {target_ip} on udp://127.0.0.1:5514")
