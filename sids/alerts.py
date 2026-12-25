import json
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum

class Severity(IntEnum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

@dataclass
class Alert:
    module: str
    rule: str
    severity: Severity
    message: str
    details: dict = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat())

COLORS = {Severity.INFO: "\033[37m", Severity.LOW: "\033[36m",
          Severity.MEDIUM: "\033[33m", Severity.HIGH: "\033[31m",
          Severity.CRITICAL: "\033[1;41m"}
RESET = "\033[0m"

class Alerter:
    def __init__(self, logfile="alerts.jsonl", min_severity=Severity.INFO):
        self.logfile = logfile
        self.min_severity = min_severity

    
    def emit(self, alert: Alert):
        if alert.severity < self.min_severity:
            return

        color = COLORS[alert.severity] if sys.stdout.isatty() else ""
        reset = RESET if color else ""

        print(f"{color}[{alert.severity.name:8}] {alert.module}/{alert.rule}: {alert.message}{reset}")
        
        record = asdict(alert)
        record["severity"] = alert.severity.name

        with open(self.logfile, "a") as f:
            f.write(json.dumps(record) + "\n")
