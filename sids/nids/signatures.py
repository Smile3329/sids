import re
from urllib.parse import unquote_to_bytes

from scapy.packet import Packet
from scapy.layers.inet import TCP, UDP

from ..alerts import Alert, Severity
from .common import Cooldown, iso, ip_pair

RULES = [
    {
        "id": "http_path_traversal", 
        "severity": "HIGH",
        "pattern": r"\.\./\.\./|/etc/passwd|/etc/shadow"
    },
    {
        "id": "sql_injection", "severity": "HIGH",
        "pattern": r"(?i)union\s+(all\s+)?select|'\s*or\s*'?1'?\s*=\s*'?1"
    },
    {
        "id": "shellshock", "severity": "CRITICAL",
        "pattern": r"\(\)\s*\{\s*:\s*;\s*\}\s*;"
    },
    {
        "id": "log4shell", "severity": "CRITICAL",
        "pattern": r"(?i)\$\{jndi:(ldap|rmi|dns)}"
    },
    {
        "id": "cleartext_ftp_password", "severity": "MEDIUM",
        "pattern": r"^PASS ", "ports": [21]
    },
    {
        "id": "http_basic_auth", "severity": "LOW",
        "pattern": r"(?i)\r\nAuthorization: Basic ", "ports": [80, 8000, 8080]
    }
]


def normalize(payload) -> bytes:
    return unquote_to_bytes(payload.replace(b"+", b" "))


def compile_rules(rules) -> list:
    compiled = []
    for r in rules:
        compiled.append({**r,
                         "regex": re.compile(r["pattern"].encode(), re.MULTILINE),
                         "severity": Severity[r["severity"]],
                         "ports": set(r.get("ports", []))
                        })
    return compiled


class SignatureDetector:
    def __init__(self, rules=RULES, cooldown=10):
        self.rules = compile_rules(rules)
        self.cooldown = Cooldown(cooldown)

    def process(self, pkt: Packet) -> list:
        pair = ip_pair(pkt)
        if pair is None:
            return []

        if TCP in pkt:
            l4 = pkt[TCP]
        elif UDP in pkt:
            l4 = pkt[UDP]
        else:
            return []
        
        if l4 is None:
            return []
        
        payload = normalize(bytes(l4.payload))
        if not payload:
            return []
        
        src, dst = pair
        now = float(pkt.time)
        alerts = []

        for rule in self.rules:
            if rule["ports"] and not (rule["ports"] & {l4.sport, l4.dport}):
                continue

            m = rule["regex"].search(payload)
            if m and self.cooldown.ready((rule["id"], src, dst), now):
                alerts.append(Alert(
                    "nids.sig", 
                    rule["id"], 
                    rule["severity"],
                    f"{rule['id']} from {src}:{l4.sport} to {dst}:{l4.dport}",
                    {
                        "src": src, 
                        "dst": dst, 
                        "sport": l4.sport,
                        "dport": l4.dport,
                        "match": m.group().decode(errors="replace")[:100]
                    },
                    timestamp=iso(now)
                ))
        return alerts