import re
from datetime import datetime


class SyslogFormatter:
    """Format ban tin mo phong theo profile tung he dieu hanh.

    Moi ban tin duoc them PRI va metadata dinh danh thong nhat.
    Facility local0 (16) duoc dung chung cho cac log mo phong cua project.
    Severity duoc lay tu ma severity Cisco hoac field level cua FortiOS.
    Neu khong tim thay severity hop le, dung Notice (5) lam mac dinh.

    device_ip la IP quan ly gia lap trong topology, khong phai source IP
    cua goi UDP thuc te. Phan raw message van giu profile rieng cua IOS XR,
    IOS XE va FortiOS.
    """

    # RFC Syslog: PRI = Facility * 8 + Severity.
    # local0 = 16; cac muc severity hop le tu 0 den 7.
    FACILITY = 16
    DEFAULT_SEVERITY = 5

    SEVERITY_BY_NAME = {
        "emergency": 0,
        "emerg": 0,
        "alert": 1,
        "critical": 2,
        "crit": 2,
        "error": 3,
        "err": 3,
        "warning": 4,
        "warn": 4,
        "notice": 5,
        "notification": 5,
        "information": 6,
        "informational": 6,
        "info": 6,
        "debug": 7,
    }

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

    @classmethod
    def _extract_severity(cls, message, os_type=None):
        """Lay severity tu ma Cisco hoac field level FortiOS."""
        if not isinstance(message, str):
            raise TypeError("message phai la chuoi")

        # Cisco message ID co dang %FACILITY-severity-MNEMONIC.
        # Tim tren toan bo message de ho tro ca IOS XR va IOS XE co timestamp.
        cisco_match = re.search(
            r"%[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*-([0-7])-[A-Za-z0-9_]+",
            message
        )
        if cisco_match:
            return int(cisco_match.group(1))

        # FortiOS raw log dung field level="..." hoac level=...
        if os_type == "FortiOS":
            forti_match = re.search(
                r'\blevel\s*=\s*"?([A-Za-z]+)"?',
                message,
                re.IGNORECASE
            )
            if forti_match:
                level_name = forti_match.group(1).lower()
                if level_name in cls.SEVERITY_BY_NAME:
                    return cls.SEVERITY_BY_NAME[level_name]

        return cls.DEFAULT_SEVERITY

    @classmethod
    def _format_pri(cls, severity):
        if not isinstance(severity, int) or not 0 <= severity <= 7:
            raise ValueError("Severity phai la so nguyen tu 0 den 7")
        pri = cls.FACILITY * 8 + severity
        return f"<{pri}>"

    def add_device_metadata(self, device, message):
        """Them PRI va metadata truoc raw log, khong sua raw message."""
        if not isinstance(message, str):
            raise TypeError("message phai la chuoi")

        severity = self._extract_severity(message, device.get("os"))
        pri = self._format_pri(severity)
        device_metadata = self._format_device_metadata(device)
        return f"{pri} {device_metadata} | {message}"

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
            raw_message = message
        else:
            raise ValueError(f"Chua ho tro he dieu hanh: {os_type}")

        return self.add_device_metadata(device, raw_message)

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
