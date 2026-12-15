
import socket


HOST = "127.0.0.1"
PORT = 5514

sock = socket.socket(
    socket.AF_INET,
    socket.SOCK_DGRAM
)

sock.bind((HOST, PORT))

print(f"UDP Receiver dang lang nghe tai {HOST}:{PORT}")
print("Dang cho Syslog...")

while True:
    data, address = sock.recvfrom(4096)

    message = data.decode("utf-8", errors="replace")

    print(f"\n[NHAN DUOC] Tu {address}")
    print(message)
