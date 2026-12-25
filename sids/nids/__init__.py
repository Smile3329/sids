import signal
from collections import Counter

from scapy.sendrecv import sniff

from ..alerts import Alert, Alerter, Severity
from ..config import load_config
from .arpwatch import ArpSpoofDetector
from .common import Cooldown, iso
from .dnswatch import DnsDetector
from .portscan import PortScanDetector
from .signatures import RULES, SignatureDetector
from .synflood import SynFloodDetector


def options(section) -> dict:
    return {k: v for k, v in section.items() if k != "enabled"}


def build_detectors(cfg: dict) -> list:
    n = cfg["nids"]
    detectors = []

    if n["portscan"]["enabled"]:
        detectors.append(("portscan", PortScanDetector(**options(n["portscan"]))))
    if n["synflood"]["enabled"]:
        detectors.append(("synflood", SynFloodDetector(**options(n["synflood"]))))
    if n["arp"]["enabled"]:
        detectors.append(("arp", ArpSpoofDetector(**options(n["arp"]))))
    if n["dns"]["enabled"]:
        detectors.append(("dns", DnsDetector(**options(n["dns"]))))
    if n["signatures"]["enabled"]:
        s = n["signatures"]
        detectors.append(("signatures", SignatureDetector(RULES + s["extra_rules"], s["cooldown"])))
        
    return detectors


def run(config_path=None, pcap=None, iface=None):
    cfg = load_config(config_path)
    alerter = Alerter(cfg["alert_log"], Severity[cfg["min_severity"]])
    detectors = build_detectors(cfg)
    packets = 0
    by_rule = Counter()
    errors = Cooldown(60)

    def handle(pkt):
        nonlocal packets
        packets += 1

        for name, detector in detectors:
            try:
                for alert in detector.process(pkt):
                    by_rule[alert.rule] += 1
                    alerter.emit(alert)
            except Exception as e:
                if errors.ready(name, float(pkt.time)):
                    alerter.emit(Alert(
                        f"nids.{name}", 
                        "module_error",
                        Severity.MEDIUM,
                        f"{type(e).__name__}: {e}",
                        timestamp=iso(float(pkt.time))
                    ))

    def stop(signum, frame):
        raise KeyboardInterrupt
    
    signal.signal(signal.SIGTERM, stop)

    names = ", ".join(n for n, _ in detectors)
    if pcap:
        print(f"NIDS reading {pcap} with detectors: {names}")
        sniff(offline=pcap, prn=handle, store=False)
    else:
        iface = iface or cfg["nids"]["iface"]
        
        print(f"NIDS sniffing on {iface or 'default interface'} with detectors: {names}")
        sniff(iface=iface, filter=cfg["nids"]["bpf"] or None, prn=handle, store=False)

    print(f"NIDS stopped after {packets} packets. Alerts by rule: {dict(by_rule.most_common()) or 'none'}")