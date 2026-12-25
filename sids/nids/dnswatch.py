import math
from collections import Counter

from scapy.layers.dns import DNS, DNSQR
from scapy.packet import Packet

from ..alerts import Alert, Severity
from .common import Cooldown, DistinctWindow, iso, ip_pair


def entropy(s):
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def base_domain(name):
    return ".".join(name.split(".")[-2:])


class DnsDetector:
    def __init__(self, blocklist=(), entropy_threshold=3.5, min_label_len=20, unique_threshold=30, window=60, cooldown=300):
        self.blocklist = {d.lower().strip(".") for d in blocklist}
        self.entropy_threshold = entropy_threshold
        self.min_label_len = min_label_len
        self.unique_threshold = unique_threshold
        self.window = window
        self.subdomains = DistinctWindow(window)
        self.cooldown = Cooldown(cooldown)

    def process(self, pkt: Packet) -> list:
        if (DNS not in pkt) or (pkt[DNS].qr != 0) or (DNSQR not in pkt):
            return []
        
        name = pkt[DNSQR].qname.decode(errors="replace").rstrip(".").lower()
        if not name:
            return []
        
        pair = ip_pair(pkt)
        src = pair[0] if pair else "?"
        now = float(pkt.time)
        alerts = []

        labels = name.split(".")
        for i in range(len(labels)):
            if (".".join(labels[i:]) in self.blocklist) and self.cooldown.ready(("block", src, name), now):
                alerts.append(Alert(
                    "nids.dns", 
                    "dns_blocklisted", 
                    Severity.HIGH,
                    f"{src} looked up blocklisted {name}",
                    {
                        "src": src, 
                        "query": name
                    }, 
                    timestamp=iso(now)
                ))
                break

        longest = max(labels, key=len)
        if (len(longest) >= self.min_label_len
            and entropy(longest) >= self.entropy_threshold
            and self.cooldown.ready(("entropy", src, base_domain(name)), now)):
            alerts.append(Alert(
                "nids.dns", 
                "dns_high_entropy", 
                Severity.MEDIUM,
                f"{src} queried random-looking name {name}",
                {
                    "src": src, 
                    "query": name,
                    "entropy": round(entropy(longest), 2)
                }, 
                timestamp=iso(now)
            ))

        base = base_domain(name)
        n = self.subdomains.add((src, base), name, now)
        if (n >= self.unique_threshold) and self.cooldown.ready(("tunnel", src, base), now):
            alerts.append(Alert(
                "nids.dns", 
                "dns_tunnel_suspected", 
                Severity.HIGH,
                f"{src} queried {n} unique names under {base} within "
                f"{self.window}s", 
                {
                    "src": src, 
                    "domain": base, 
                    "unique": n
                },
                timestamp=iso(now)
            ))
        
        return alerts