from datetime import datetime


class SyslogFormatter:
    """Format ban tin mo phong theo kieu hien thi cua tung he dieu hanh.

    Luu y:
    - Day la formatter cho payload mo phong, khong phai bo tao RFC5424 day du.
    - IOS XR can node-id, process-name va PID. Trong project hien tai,
      cac gia tri nay la profile mo phong, khong phai thong tin doc tu thiet bi that.
    - IOS XE co the hien thi timestamp va message theo cau hinh logging.
      Project dung dang timestamp co dau * de danh dau dong ho mo phong/chua
      duoc xac nhan la dong ho dong bo cua thiet bi.
    """

    @staticmethod
    def _format_timestamp(timestamp):
        if not isinstance(timestamp, datetime):
            raise TypeError("timestamp phai la datetime")
        return timestamp.strftime("%b %d %H:%M:%S.%f")[:-3]

    def format_message(self, device, timestamp, message, metadata=None):
        metadata = metadata or {}
        os_type = device.get("os")

        if os_type == "IOS XR":
            return self._format_ios_xr(
                device, timestamp, message, metadata
            )
        if os_type == "IOS XE":
            return self._format_ios_xe(timestamp, message)
        if os_type == "FortiOS":
            # FortiOS log la cau truc key-value rieng, khong chen header Cisco.
            return message

        raise ValueError(f"Chua ho tro he dieu hanh: {os_type}")

    def _format_ios_xr(self, device, timestamp, message, metadata):
        node_id = metadata.get("node_id", "RP/0/RSP0/CPU0")
        process_name = metadata.get("process_name", "ifmgr")
        process_id = metadata.get("process_id", 397)
        hostname = device["hostname"]

        # node-id:hostname:timestamp : process-name[pid]: message
        return (
            f"{node_id}:{hostname}:{self._format_timestamp(timestamp)} : "
            f"{process_name}[{process_id}]: {message}"
        )

    def _format_ios_xe(self, timestamp, message):
        # Dang timestamp co dau * duoc dung nhu profile mo phong.
        # Khong chen hostname vao day message neu chua xac nhan cau hinh
        # logging origin-id/hostname-prefix tren thiet bi.
        return f"*{self._format_timestamp(timestamp)}: {message}"
