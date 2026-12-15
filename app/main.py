import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(BASE_DIR, "app")
SCENARIO_DIR = os.path.join(BASE_DIR, "kichban")

sys.path.insert(0, BASE_DIR)
sys.path.insert(0, APP_DIR)
sys.path.insert(0, SCENARIO_DIR)

from config_loader import load_topology
from simulation_clock import SimulationClock, generate_start_time
from syslog_generator import SyslogGenerator
from syslog_sender import SyslogSender
from scenario_manager import select_scenario
from simulation.random_simulator import run_random_simulation


def select_mode():
    print("\n======================================")
    print("       NETWORK SYSLOG GENERATOR")
    print("======================================")
    print("1. Chay kich ban rieng le")
    print("2. Chay mo phong ngau nhien")
    print("0. Thoat chuong trinh")
    print("======================================")

    return input("Chon che do chay: ").strip()


def main():
    print("======================================")
    print("       NETWORK SYSLOG GENERATOR")
    print("======================================")

    topology = load_topology()

    print("\nTopology da duoc tai thanh cong.")
    print("So thiet bi:", len(topology["devices"]))
    print("So ket noi:", len(topology["links"]))

    mode = select_mode()

    if mode == "0":
        print("\nChuong trinh ket thuc.")
        return

    if mode not in ["1", "2"]:
        print("\nLua chon khong hop le!")
        return

    # Tao thoi gian bat dau cho phien mo phong
    start_time = generate_start_time()

    print("\nThoi gian bat dau mo phong:", start_time)

    generator = SyslogGenerator(topology)

    sender = SyslogSender(
        host="127.0.0.1",
        port=5514
    )

    try:
        if mode == "1":
            # Chay mot kich ban do nguoi dung lua chon
            selected_scenario = select_scenario()

            if selected_scenario is not None:
                clock = SimulationClock(
                    start_time=start_time,
                    speed=60
                )

                selected_scenario(
                    topology=topology,
                    clock=clock,
                    generator=generator,
                    sender=sender,
                    mode="accelerated"
                )

        elif mode == "2":
            # Chay nhieu kich ban ngau nhien
            run_random_simulation(
                topology=topology,
                start_time=start_time,
                generator=generator,
                sender=sender
            )

    finally:
        sender.close()

    print("\n======================================")
    print("       CHUONG TRINH KET THUC")
    print("======================================")


if __name__ == "__main__":
    main()