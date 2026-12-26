from datetime import datetime, timedelta
import random
import time


def generate_start_time():
    """Tao thoi gian mo phong ngau nhien trong 30 ngay gan nhat, tu 08:00 den 17:59."""
    current_time = datetime.now()
    random_days = random.randint(1, 30)
    random_hour = random.randint(8, 17)
    random_minute = random.randint(0, 59)
    random_second = random.randint(0, 59)

    return (current_time - timedelta(days=random_days)).replace(
        hour=random_hour,
        minute=random_minute,
        second=random_second,
        microsecond=0
    )


class ScenarioClock:
    """Dong ho rieng cho mot kich ban, neo vao luc kich ban thuc su duoc khoi chay.

    now() van doc dong ho mo phong chung.
    get_time_at(offset) tinh timestamp tu moc bat dau rieng cua kich ban.
    wait() su dung toc do cua dong ho chung.
    """

    def __init__(self, shared_clock):
        self.shared_clock = shared_clock
        self.start_time = shared_clock.now()
        self.speed = shared_clock.speed

    def now(self):
        return self.shared_clock.now()

    def get_time_at(self, offset_seconds):
        if offset_seconds < 0:
            raise ValueError("offset_seconds khong duoc am")
        return self.start_time + timedelta(seconds=offset_seconds)

    def wait(self, simulation_seconds):
        self.shared_clock.wait(simulation_seconds)


class SimulationClock:
    """Dong ho mo phong tang toc, co the chia se cho nhieu thread.

    Dong ho chung dieu khien toc do thoi gian. Moi kich ban can tao mot
    ScenarioClock de timestamp cua no tinh tu thoi diem kich ban bat dau,
    khong tinh tu thoi diem bat dau toan bo chuong trinh.
    """

    def __init__(self, start_time=None, speed=600):
        if speed <= 0:
            raise ValueError("speed phai lon hon 0")
        if start_time is None:
            start_time = datetime.now()

        self.start_time = start_time
        self.speed = speed
        self.real_start = time.monotonic()

    def now(self):
        """Tra ve thoi gian mo phong hien tai."""
        elapsed_real = time.monotonic() - self.real_start
        return self.start_time + timedelta(seconds=elapsed_real * self.speed)

    def get_time_at(self, offset_seconds):
        """Tra ve moc thoi gian tinh tu luc bat dau toan bo mo phong.

        Giu lai de tuong thich voi cac doan code khac dang su dung SimulationClock.
        Trong random simulation, moi kich ban se nhan ScenarioClock rieng.
        """
        if offset_seconds < 0:
            raise ValueError("offset_seconds khong duoc am")
        return self.start_time + timedelta(seconds=offset_seconds)

    def create_scenario_clock(self):
        """Tao dong ho neo rieng tai thoi diem kich ban duoc khoi chay."""
        return ScenarioClock(self)

    def wait(self, simulation_seconds):
        """Tam dung thread hien tai theo so giay mo phong."""
        if simulation_seconds < 0:
            raise ValueError("simulation_seconds khong duoc am")
        time.sleep(simulation_seconds / self.speed)


if __name__ == "__main__":
    clock = SimulationClock(speed=600)
    scenario_clock = clock.create_scenario_clock()
    print("Thoi gian mo phong bat dau:")
    print(clock.now())
    print("\nCho 2 giay thuc te...")
    time.sleep(2)
    print("\nThoi gian mo phong sau 2 giay:")
    print(clock.now())
    print("\nThoi diem offset 5 phut cua kich ban:")
    print(scenario_clock.get_time_at(300))
