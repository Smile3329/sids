import os
import re
import time
from collections import defaultdict, deque

from ..alerts import Alert, Severity

RULES = [
    {
        "id": "ssh_failed_password", 
        "severity": Severity.MEDIUM,
        "pattern": r"sshd\[\d+\]: Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)",
        "key": "ip", 
        "threshold": 5, 
        "window": 60
    },
    {
        "id": "ssh_accepted_login", 
        "severity": Severity.INFO,
        "pattern": r"sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)"
    },
    {  
        "id": "sudo_auth_failure", 
        "severity": Severity.MEDIUM,
        "pattern": r"sudo: .*pam_unix\(sudo:auth\): authentication failure;.*ruser=(?P<user>\S*)",
        "key": "user", 
        "threshold": 3, 
        "window": 120
    },
    {
        "id": "su_failure", 
        "severity": Severity.MEDIUM,
        "pattern": r"su(\[\d+\])?: pam_unix\(su(-l)?:auth\): authentication failure;.*ruser=(?P<user>\S*)",
        "key": "user",
        "threshold": 3, 
        "window": 120
    },
    {
        "id": "sudo_command", 
        "severity": Severity.LOW,
        "pattern": r"sudo: +(?P<user>\S+) : .*COMMAND=(?P<command>.+)$"
    },
    {
        "id": "user_created", 
        "severity": Severity.HIGH,
        "pattern": r"useradd\[\d+\]: new user: name=(?P<user>[^,]+)"
    },
    {
        "id": "user_added_to_group", 
        "severity": Severity.HIGH,
        "pattern": r"usermod\[\d+\]: add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"
    }
]

for r in RULES:
    r["regex"] = re.compile(r["pattern"])


class LogFollower:
    def __init__(self, path: str, from_start=False):
        self.path = path
        self.file = None
        self.inode = None
        self._open(seek_end=not from_start)

    def _open(self, seek_end: bool):
        self.file = open(self.path, "r", errors="replace")
        self.inode = os.fstat(self.file.fileno()).st_ino

        if seek_end:
            self.file.seek(0, os.SEEK_END)

    def read_new_lines(self) -> list[str]:
        lines = self.file.readlines()
        try:
            st = os.stat(self.path)

            if st.st_ino != self.inode:
                lines += self.file.readlines()
                self.file.close()
                self._open(seek_end=False)
            elif st.st_size < self.file.tell():
                self.file.seek(0)
        except FileNotFoundError:
            pass
        
        return [l.rstrip("\n") for l in lines]


class ThresholdTracker:
    def __init__(self):
        self.events = defaultdict(deque)

    def hit(self, rule_id: str, key: str, threshold: int, window: int, now=None) -> bool:
        now = time.time() if now is None else now
        q = self.events[(rule_id, key)]
        q.append(now)

        while q and q[0] < now - window:
            q.popleft()

        if len(q) >= threshold:
            q.clear()
            return True
        
        return False


class LogMonitor:
    def __init__(self, path="/var/log/auth.log", from_start=False):
        self.fileollower = LogFollower(path, from_start)
        self.tracker = ThresholdTracker()

    def analyze_line(self, line: str, now=None) -> list[Alert]:
        alerts = []

        for rule in RULES:
            m = rule["regex"].search(line)

            if not m:
                continue

            fields = m.groupdict()
            if "threshold" in rule:
                key = fields.get(rule.get("key"), "*")

                if self.tracker.hit(rule["id"], key, rule["threshold"],
                                    rule["window"], now):
                    alerts.append(Alert(
                        "logs", 
                        rule["id"] + "_bruteforce", 
                        Severity.HIGH,
                        f"{rule['threshold']}+ '{rule['id']}' events for "
                        f"{key} within {rule['window']}s", 
                        fields
                    ))
            else:
                alerts.append(Alert("logs", rule["id"], rule["severity"], line, fields))
        
        return alerts

    def check(self) -> list[Alert]:
        alerts = []
        for line in self.fileollower.read_new_lines():
            alerts += self.analyze_line(line)
        return alerts