from datetime import datetime


class SyslogFormatter:
    """Format ban tin mo phong theo kieu hien thi cua tung he dieu hanh.

    Moi ban tin duoc bo sung metadata dinh danh thong nhat:
    device_id, hostname va device_ip. device_ip la IP quan ly gia lap
    khai bao trong topology, khong phai source IP cua goi UDP thuc te.

    Phan raw message van giu profile rieng cua IOS XR, IOS XE va FortiOS.
    """

    @staticmethod
    def _format_timestamp(timestamp):
        if not isinstance(timestamp, datetime):
            raise TypeError("timestamp phai la datetime")
        return timestamp.strftime("%b %d %H:%M:%S.%f")[:-3]

    @staticmethod
    def _format_device_metadata(device):
        required_fields = ("id", "hostname", "device_ip")
        missing = [field for field in required_fields if not device.get(field)]
        if missing:
            raise ValueError(
                "Thieu truong dinh danh thiet bi: " + ", ".join(missing)
            )

        return (
            f'device_id="{device["id"]}" '
            f'hostname="{device["hostname"]}" '
            f'device_ip="{device["device_ip"]}"'
        )

    def format_message(self, device, timestamp, message, metadata=None):
        metadata = metadata or {}
        os_type = device.get("os")

        if os_type == "IOS XR":
            raw_message = self._format_ios_xr(
                device, timestamp, message, metadata
            )
        elif os_type == "IOS XE":
            raw_message = self._format_ios_xe(timestamp, message)
        elif os_type == "FortiOS":
            # FortiOS log giu nguyen cau truc key-value goc.
            raw_message = message
        else:
            raise ValueError(f"Chua ho tro he dieu hanh: {os_type}")

        # Metadata dung chung giup Logstash nhan dien thiet bi,
        # ke ca khi raw message cua mot so OS khong co hostname.
        return f'{self._format_device_metadata(device)} | {raw_message}'

    def _format_ios_xr(self, device, timestamp, message, metadata):
        node_id = metadata.get("node_id", "RP/0/RSP0/CPU0")
        process_name = metadata.get("process_name", "ifmgr")
        process_id = metadata.get("process_id", 397)
        hostname = device["hostname"]

        return (
            f"{node_id}:{hostname}:{self._format_timestamp(timestamp)} : "
            f"{process_name}[{process_id}]: {message}"
        )

    def _format_ios_xe(self, timestamp, message):
        return f"*{self._format_timestamp(timestamp)}: {message}"
