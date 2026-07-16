import socket

message = ("<134>CEF:0|Ubiquiti|UniFi Network|9.3.33|9001|Threat Detected and Blocked|9|"
           "UNIFIcategory=Security UNIFIsubCategory=Intrusion Prevention src=203.0.113.42 "
           "dst=192.168.1.20 dpt=443 msg=Test IDS event")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(message.encode(), ("127.0.0.1", 5514))
print("Sent test CEF event to udp://127.0.0.1:5514")

