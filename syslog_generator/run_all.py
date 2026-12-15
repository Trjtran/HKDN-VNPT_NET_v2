
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def main():
    steps = [
        ("Check Python", ["--version"]),
        ("Check dependencies", ["-c", "import yaml"]),
        ("Check syntax", [
            "-m", "compileall", "-q",
            "syslog_generator.py",
            "test_syslog_generator.py"
        ]),
        ("Run unit tests", ["-m", "unittest", "-v"]),
        ("Run all scenarios", [
            "syslog_generator.py", "--dry-run"
        ]),
        ("Export syslog", [
            "syslog_generator.py",
            "--output", "output/syslog.log"
        ]),
    ]

    print("=" * 50)
    print("VNPT N4.2 - AUTOMATED TEST")
    print("=" * 50)

    for i, (name, args) in enumerate(steps, 1):
        print(f"\n[{i}/{len(steps)}] {name}", flush=True)

        result = subprocess.run(
            [sys.executable, *args],
            cwd=BASE_DIR
        )

        if result.returncode != 0:
            print(f"\nFAILED: {name}")
            return 1

    print("\n" + "=" * 50)
    print("ALL CHECKS PASSED")
    print("Output: output/syslog.log")
    print("=" * 50)

    return 0


if __name__ == "__main__":
    sys.exit(main())
