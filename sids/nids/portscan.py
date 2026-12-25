from scapy.layers.inet import ICMP, TCP
from scapy.packet import Packet

from ..alerts import Alert, Severity
from .common import ACK, FIN, PSH, SYN, URG, Cooldown, DistinctWindow, iso, ip_pair

STEALTH = {
    0: "NULL", 
    FIN: "FIN", 
    FIN | PSH | URG: "Xmas", 
    SYN | FIN: "SYN-FIN"
}


class PortScanDetector:
    def __init__(self, ports_threshold=20, hosts_threshold=10, window=10, cooldown=60):
        self.ports_threshold = ports_threshold
        self.hosts_threshold = hosts_threshold
        self.ports = DistinctWindow(window)
        self.hosts = DistinctWindow(window)
        self.window = window
        self.cooldown = Cooldown(cooldown)

    def process(self, pkt: Packet) -> list:
        pair = ip_pair(pkt)

        if pair is None:
            return []
        
        src, dst = pair
        now = float(pkt.time)

        if TCP in pkt:
            return self._tcp(pkt[TCP], src, dst, now)
        
        if ICMP in pkt and pkt[ICMP].type == 8:
            return self._ping(src, dst, now)
        
        return []

    def _tcp(self, tcp, src, dst, now: float) -> list:
        flags = int(tcp.flags)
        alerts = []

        if (flags in STEALTH) and self.cooldown.ready(("stealth", src, flags), now):
            alerts.append(Alert(
                "nids.portscan", 
                "stealth_scan", 
                Severity.HIGH,
                f"{STEALTH[flags]} scan packet from {src} to {dst}:{tcp.dport}",
                {
                    "src": src, 
                    "dst": dst, 
                    "dport": tcp.dport,
                    "flags": STEALTH[flags]
                }, 
                timestamp=iso(now)
            ))
            
        if (flags & SYN) and not (flags & ACK):
            n = self.ports.add((src, dst), tcp.dport, now)
            
            if (n >= self.ports_threshold) and self.cooldown.ready(("ports", src, dst), now):
                ports = sorted(self.ports.values((src, dst)))
                alerts.append(Alert(
                    "nids.portscan", 
                    "port_scan", 
                    Severity.HIGH,
                    f"{src} tried {n} ports on {dst} within {self.window}s",
                    {
                        "src": src, 
                        "dst": dst, 
                        "ports": ports[:50]
                    },
                    timestamp=iso(now)
                ))
                
        return alerts

    def _ping(self, src, dst, now: float) -> list:
        n = self.hosts.add(src, dst, now)
        if n >= self.hosts_threshold and self.cooldown.ready(("sweep", src), now):
            return [Alert(
                "nids.portscan", 
                "ping_sweep", 
                Severity.MEDIUM,
                f"{src} pinged {n} hosts within {self.window}s",
                {
                    "src": src, 
                    "targets": sorted(self.hosts.values(src))[:50]
                },
                timestamp=iso(now)
            )]
        
        return []   