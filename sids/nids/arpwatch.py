from scapy.layers.l2 import ARP
from scapy.packet import Packet

from ..alerts import Alert, Severity
from .common import Cooldown, iso


class ArpSpoofDetector:
    def __init__(self, max_ips_per_mac=3, cooldown=60):
        self.ip_to_mac = {}
        self.mac_to_ips = {}
        self.max_ips_per_mac = max_ips_per_mac
        self.cooldown = Cooldown(cooldown)

    def process(self, pkt: Packet) -> list:
        if ARP not in pkt:
            return []
        
        arp = pkt[ARP]
        ip, mac = arp.psrc, arp.hwsrc.lower()

        if ip == "0.0.0.0":
            return []
        
        now = float(pkt.time)
        alerts = []

        old = self.ip_to_mac.get(ip)
        if (old is not None and old != mac) and self.cooldown.ready(("changed", ip), now):
            alerts.append(Alert(
                "nids.arp", 
                "arp_mac_changed", 
                Severity.HIGH,
                f"{ip} moved from {old} to {mac} (ARP spoofing?)",
                {
                    "ip": ip, 
                    "old_mac": old, 
                    "new_mac": mac,
                    "op": "reply" if arp.op == 2 else "request"
                },
                timestamp=iso(now)
            ))
        
        self.ip_to_mac[ip] = mac

        ips = self.mac_to_ips.setdefault(mac, set())
        ips.add(ip)
        if (len(ips) > self.max_ips_per_mac) and self.cooldown.ready(("many", mac), now):
            alerts.append(Alert(
                "nids.arp", 
                "arp_mac_claims_many_ips", 
                Severity.MEDIUM,
                f"{mac} claims {len(ips)} IP addresses",
                {
                    "mac": mac, 
                    "ips": sorted(ips)
                }, 
                timestamp=iso(now)
            ))
        
        return alerts