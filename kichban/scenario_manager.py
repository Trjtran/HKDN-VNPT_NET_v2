from scenario_001_rt_sw1_link_down import run_scenario as run_sc001
from scenario_002_rt_sw2_link_down import run_scenario as run_sc002
from scenario_003_fw_rt_link_down import run_scenario as run_sc003
from scenario_004_interface_flapping import run_scenario as run_sc004
from scenario_005_bgp_neighbor import run_scenario as run_sc005
from scenario_006_cpu_high import run_scenario as run_sc006
from scenario_007_firewall_traffic_denied import run_scenario as run_sc007
from scenario_008_device_reboot import run_scenario as run_sc008
from scenario_009_bgp_malformed_update import run_scenario as run_sc009
from scenario_019_admin_login_failed import run_scenario as run_sc019
from scenario_020_admin_config_changed import run_scenario as run_sc020
from scenario_024_firewall_traffic_allowed import run_scenario as run_sc024
from scenario_025_ssh_brute_force import run_scenario as run_sc025
from scenario_026_firewall_session_exhaustion import run_scenario as run_sc026


SCENARIOS = {
    "1": {
        "id": "SC-001",
        "name": "RT - SW1 mat ket noi",
        "run": run_sc001
    },
    "2": {
        "id": "SC-002",
        "name": "RT - SW2 mat ket noi",
        "run": run_sc002
    },
    "3": {
        "id": "SC-003",
        "name": "FW - RT mat ket noi",
        "run": run_sc003
    },
    "4": {
        "id": "SC-004",
        "name": "Interface Flapping - RT",
        "run": run_sc004
    },
    "5": {
        "id": "SC-005",
        "name": "BGP Neighbor Down / Up - RT",
        "run": run_sc005
    },
    "6": {
        "id": "SC-006",
        "name": "CPU High - SW1",
        "run": run_sc006
    },
    "7": {
        "id": "SC-007",
        "name": "Firewall Traffic Denied",
        "run": run_sc007
    },
    "8": {
        "id": "SC-008",
        "name": "Device Reboot - RT ASR 9000",
        "run": run_sc008
    },
    "9": {
        "id": "SC-009",
        "name": "BGP Malformed UPDATE - RT",
        "run": run_sc009
    },
    "10": {
        "id": "SC-019",
        "name": "FortiGate Admin Login Failed - Brute-force",
        "run": run_sc019
    },
    "11": {
        "id": "SC-020",
        "name": "FortiGate Admin Configuration Changed",
        "run": run_sc020
    },
    "12": {
        "id": "SC-024",
        "name": "FortiGate Traffic Allowed",
        "run": run_sc024
    },
    "13": {
        "id": "SC-025",
        "name": "SSH Brute Force - SW1 Catalyst 9300",
        "run": run_sc025
    },
    "14": {
        "id": "SC-026",
        "name": "FortiGate Session Table Exhaustion - overlapping incidents",
        "run": run_sc026
    }
}


def show_scenarios():
    print("\n======================================")
    print("         DANH SACH KICH BAN")
    print("======================================")

    for key, scenario in SCENARIOS.items():
        print(f'{key}. {scenario["id"]} - {scenario["name"]}')

    print("0. Thoat chuong trinh")
    print("======================================")


def select_scenario():
    show_scenarios()

    choice = input("Chon kich ban muon chay: ").strip()

    if choice == "0":
        return None

    if choice not in SCENARIOS:
        print("Lua chon khong hop le!")
        return None

    return SCENARIOS[choice]["run"]