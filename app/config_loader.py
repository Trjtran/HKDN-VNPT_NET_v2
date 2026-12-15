import json
import os


def load_topology():
    # Xác định đường dẫn đến topology.json
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config_path = os.path.join(base_dir, "config", "topology.json")

    # Đọc file JSON
    with open(config_path, "r", encoding="utf-8") as file:
        topology = json.load(file)

    return topology


def check_topology(topology):
    devices = topology["devices"]
    links = topology["links"]

    print("===== NETWORK TOPOLOGY =====")

    print(f"So luong thiet bi: {len(devices)}")
    print(f"So luong ket noi: {len(links)}")

    print("\n===== DANH SACH THIET BI =====")

    for device in devices:
        print(
            f'{device["id"]} - '
            f'{device["hostname"]} - '
            f'{device["model"]} - '
            f'{device["os"]}'
        )

    print("\n===== DANH SACH KET NOI =====")

    for link in links:
        print(
            f'{link["device_a"]} '
            f'({link["interface_a"]}) <--> '
            f'{link["device_b"]} '
            f'({link["interface_b"]})'
        )


if __name__ == "__main__":
    topology = load_topology()
    check_topology(topology)