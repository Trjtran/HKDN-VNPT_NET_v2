class SyslogGenerator:

    def __init__(self, topology):
        self.topology = topology
        self.devices = {
            device["id"]: device
            for device in topology["devices"]
        }

    # Lay thong tin thiet bi
    def get_device(self, device_id):
        if device_id not in self.devices:
            raise ValueError(
                f"Khong tim thay thiet bi: {device_id}"
            )

        return self.devices[device_id]

    # Tao noi dung Syslog theo he dieu hanh
    def generate_message(
        self,
        device_id,
        event_type,
        interface,
        state
    ):

        device = self.get_device(device_id)
        os_type = device["os"]

        if os_type == "IOS XR":
            return self.generate_ios_xr_message(
                event_type,
                interface,
                state
            )

        elif os_type == "IOS XE":
            return self.generate_ios_xe_message(
                event_type,
                interface,
                state
            )

        else:
            raise ValueError(
                f"Chua ho tro he dieu hanh: {os_type}"
            )

    # ======================================
    # CISCO IOS XR - ASR 9000
    # Tham chieu: IOS XR 7.11.x
    # ======================================

    def generate_ios_xr_message(
        self,
        event_type,
        interface,
        state
    ):

        if state not in ["Down", "Up"]:
            raise ValueError(
                "Trang thai IOS XR phai la Down hoac Up"
            )

        if event_type == "LINK":

            return (
                f"%PKT_INFRA-LINK-3-UPDOWN : "
                f"Interface {interface}, changed state to {state}"
            )

        elif event_type == "LINEPROTO":

            return (
                f"%PKT_INFRA-LINEPROTO-5-UPDOWN : "
                f"Line protocol on Interface {interface}, "
                f"changed state to {state}"
            )

        else:
            raise ValueError(
                f"Loai su kien IOS XR khong hop le: {event_type}"
            )

    # ======================================
    # CISCO IOS XE - CATALYST 9300
    # Tham chieu: IOS XE 17.9.x
    # ======================================

    def generate_ios_xe_message(
        self,
        event_type,
        interface,
        state
    ):

        if state not in ["down", "up"]:
            raise ValueError(
                "Trang thai IOS XE phai la down hoac up"
            )

        if event_type == "LINK":

            return (
                f"%LINK-3-UPDOWN: "
                f"Interface {interface}, changed state to {state}"
            )

        elif event_type == "LINEPROTO":

            return (
                f"%LINEPROTO-5-UPDOWN: "
                f"Line protocol on Interface {interface}, "
                f"changed state to {state}"
            )

        else:
            raise ValueError(
                f"Loai su kien IOS XE khong hop le: {event_type}"
            )


# ======================================
# KIEM TRA SYSLOG GENERATOR
# ======================================

if __name__ == "__main__":

    import os
    import sys

    sys.path.append(
        os.path.dirname(os.path.abspath(__file__))
    )

    from config_loader import load_topology

    topology = load_topology()
    generator = SyslogGenerator(topology)

    print("===== CISCO IOS XR - ASR 9000 =====")

    print(
        generator.generate_message(
            "RT",
            "LINK",
            "TenGigE0/0/0/1",
            "Down"
        )
    )

    print(
        generator.generate_message(
            "RT",
            "LINEPROTO",
            "TenGigE0/0/0/1",
            "Down"
        )
    )

    print("\n===== CISCO IOS XE - CATALYST 9300 =====")

    print(
        generator.generate_message(
            "SW1",
            "LINK",
            "TenGigabitEthernet1/1/1",
            "down"
        )
    )

    print(
        generator.generate_message(
            "SW1",
            "LINEPROTO",
            "TenGigabitEthernet1/1/1",
            "down"
        )
    )