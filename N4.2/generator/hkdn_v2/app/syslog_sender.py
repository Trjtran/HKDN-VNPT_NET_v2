import socket

class SyslogSender:
    def __init__(self, host="127.0.0.1", port=5514):
        """
        host: IP máy nhận Syslog.
        port: UDP port máy nhận Syslog.
        """

        self.host = host
        self.port = port

        # Tạo UDP socket
        self.sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )
        
    
    def send(self, message):
        """
        Gửi một thông điệp Syslog qua UDP.
        Trả về True nếu gửi thành công tại phía socket,
        False nếu gặp lỗi khi gửi.
        """

        try:
            data = message.encode("utf-8")

            self.sock.sendto(
                data,
                (self.host, self.port)
            )

            print(f"[SENT] {self.host}:{self.port} | {message}")
            return True

        except OSError as error:
            print(f"[ERROR] Khong gui duoc Syslog: {error}")
            return False



    def close(self):
        """
        Đóng UDP socket.
        """

        self.sock.close()


if __name__ == "__main__":

    sender = SyslogSender(
        host="127.0.0.1",
        port=5514
    )

    test_message = (
        "<134>Dec 14 10:00:00 ASR9000 "
        "TEST: Syslog UDP test message"
    )

    sender.send(test_message)

    sender.close()