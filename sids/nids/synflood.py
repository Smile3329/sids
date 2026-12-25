from scapy.layers.inet import TCP
from scapy.packet import Packet

from ..alerts import Alert, Severity
from .common import ACK, SYN, Cooldown, DistinctWindow, RateWindow, iso, ip_pair


class SynFloodDetector:
    def __init__(self, threshold=200, window=1, cooldown=30):
        self.threshold = threshold
        self.window = window
        self.rate = RateWindow(window)
        self.sources = DistinctWindow(window)
        self.cooldown = Cooldown(cooldown)

    def process(self, pkt: Packet) -> list:
        pair = ip_pair(pkt)

        if (pair is None) or (TCP not in pkt):
            return []
        
        flags = int(pkt[TCP].flags)

        if not (flags & SYN) or flags & ACK:
            return []
        
        src, dst = pair
        now = float(pkt.time)

        target = (dst, pkt[TCP].dport)

        n = self.rate.add(target, now)
        srcs = self.sources.add(target, src, now)

        if (n >= self.threshold) and self.cooldown.ready(target, now):
            spoofed = srcs > (n // 2)

            return [Alert(
                "nids.synflood", 
                "syn_flood", 
                Severity.CRITICAL,
                f"{n} SYNs to {dst}:{target[1]} within {self.window}s from {srcs} source(s)" + (" (spoofed?)" if spoofed else ""),
                {
                    "dst": dst, 
                    "dport": target[1], 
                    "syns": n,
                    "distinct_sources": srcs, 
                    "likely_spoofed": spoofed
                },
                timestamp=iso(now)
            )]
        
        return []