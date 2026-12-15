import random

from scenario_manager import SCENARIOS
from simulation_clock import SimulationClock

# Khoang nghi giua hai kich ban: 1-6 gio mo phong.
MIN_GAP = 1 * 60 * 60
MAX_GAP = 6 * 60 * 60

# 1 giay thuc te = 600 giay mo phong (10 phut).
SIMULATION_SPEED = 600


def _run_scenario(scenario, topology, shared_clock, generator, sender):
    """Chay mot kich ban tron ven, khong chay song song voi kich ban khac."""
    scenario_id = scenario["id"]
    scenario_name = scenario["name"]

    # Neo timestamp cua kich ban tai thoi diem bat dau thuc te.
    scenario_clock = shared_clock.create_scenario_clock()

    print("\n======================================")
    print(f"BAT DAU {scenario_id}: {scenario_name}")
    print("Thoi diem mo phong:", scenario_clock.start_time)
    print("======================================")

    scenario["run"](
        topology=topology,
        clock=scenario_clock,
        generator=generator,
        sender=sender,
        mode="accelerated"
    )

    print(f"\n[HOAN TAT] {scenario_id}: {scenario_name}")


def run_random_simulation(topology, start_time, generator, sender):
    """Chay lien tuc cac vong 12 kich ban, tuan tu va khong chong lan.

    Moi vong xao tron lai thu tu. Moi kich ban chi duoc chay mot lan trong
    mot vong. Chi chuyen sang kich ban tiep theo sau khi kich ban hien tai
    hoan tat va het khoang nghi ngau nhien 1-6 gio mo phong.
    """
    scenarios = list(SCENARIOS.values())

    if not scenarios:
        print("Khong co kich ban nao trong SCENARIOS.")
        return

    scenario_ids = [scenario["id"] for scenario in scenarios]
    if len(scenario_ids) != len(set(scenario_ids)):
        print("[LOI] SCENARIOS co ID bi trung. Hay kiem tra scenario_manager.py.")
        return

    clock = SimulationClock(start_time=start_time, speed=SIMULATION_SPEED)

    print("\n======================================")
    print("       RANDOM SIMULATION")
    print("======================================")
    print("Tong so kich ban moi vong:", len(scenarios))
    print("Khoang nghi giua cac kich ban: 1-6 gio mo phong")
    print("Toc do: 1 giay thuc te = 10 phut mo phong")
    print("Che do: chay tuan tu, KHONG chong lan")
    print("So vong: lien tuc, khong gioi han")
    print("Nhan Ctrl+C de dung.")
    print("Thoi diem bat dau:", clock.now())

    round_number = 0
    total_completed = 0

    try:
        while True:
            round_number += 1
            round_scenarios = list(scenarios)
            random.shuffle(round_scenarios)

            print("\n\n######################################")
            print(f"BAT DAU VONG {round_number}")
            print("######################################")
            print("Thu tu kich ban trong vong:")
            for index, scenario in enumerate(round_scenarios, start=1):
                print(f'{index}. {scenario["id"]} - {scenario["name"]}')

            for index, scenario in enumerate(round_scenarios, start=1):
                _run_scenario(scenario, topology, clock, generator, sender)
                total_completed += 1

                print(
                    f"[TIEN DO] Vong {round_number}: "
                    f"hoan tat {index}/{len(round_scenarios)} kich ban "
                )

                # Nghi sau moi kich ban, ke ca kich ban cuoi vong, truoc khi
                # bat dau vong tiep theo. Khoang nghi la thoi gian mo phong.
                gap = random.randint(MIN_GAP, MAX_GAP)
                real_gap = gap / SIMULATION_SPEED
                print(
                    f"[CHO] Cho {gap // 3600} gio "
                    f"({real_gap:.1f} giay thuc te) truoc khi bat dau "
                    "kich ban tiep theo."
                )
                clock.wait(gap)

    except KeyboardInterrupt:
        print("\n\n======================================")
        print("NHAN CTRL+C - DA DUNG RANDOM SIMULATION")
        print("======================================")
        print("So vong da bat dau:", round_number)
        print("Tong so kich ban da hoan tat:", total_completed)
        print("Thoi diem mo phong khi dung:", clock.now())
        print("RANDOM SIMULATION DA DUNG.")
