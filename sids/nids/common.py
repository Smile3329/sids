from collections import defaultdict, deque
from datetime import datetime, timezone

from scapy.packet import Packet
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def ip_pair(pkt: Packet) -> tuple:
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    
    return None


class DistinctWindow:
    def __init__(self, window: int):
        self.window = window
        self.seen = defaultdict(dict)

    def add(self, key, value, now: float) -> int:
        values = self.seen[key]
        values[value] = now
        cutoff = now - self.window

        for v in [v for v, t in values.items() if t < cutoff]:
            del values[v]

        return len(values)

    def values(self, key) -> list:
        return list(self.seen[key])


class RateWindow:
    def __init__(self, window: int):
        self.window = window
        self.events = defaultdict(deque)

    def add(self, key, now) -> int:
        q = self.events[key]
        q.append(now)

        while q and (q[0] < (now - self.window)):
            q.popleft()

        return len(q)


class Cooldown:
    def __init__(self, seconds: int):
        self.seconds = seconds
        self.last = {}

    def ready(self, key: tuple, now: float) -> bool:
        last_time = self.last.get(key, float("-inf"))

        if now - last_time < self.seconds:
            return False
        self.last[key] = now

        return True