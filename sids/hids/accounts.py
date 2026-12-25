from ..alerts import Alert, Severity

def read_colon_file(path: str) -> list[list[str]]:
    with open(path) as f:
        return [line.rstrip("\n").split(":") for line in f
                if line.strip() and not line.startswith("#")]


def audit_accounts(passwd="/etc/passwd", shadow="/etc/shadow"):
    alerts = []
    for name, _pw, uid, *_rest in read_colon_file(passwd):
        if uid == "0" and name != "root":
            alerts.append(Alert("accounts", "extra_uid0", Severity.CRITICAL,
                                f"Account '{name}' has UID 0 (root powers)",
                                {"user": name}))
    try:
        for name, pw_hash, *_rest in read_colon_file(shadow):
            if pw_hash == "":
                alerts.append(Alert("accounts", "empty_password",
                                    Severity.CRITICAL,
                                    f"Account '{name}' has NO password",
                                    {"user": name}))
    except PermissionError:
        alerts.append(Alert("accounts", "shadow_unreadable", Severity.LOW,
                            "Cannot read /etc/shadow (run as root)"))
    return alerts


class AccountMonitor:
    def __init__(self):
        self.reported = set()

    def check(self):
        new = []
        for a in audit_accounts():
            key = (a.rule, a.details.get("user"))
            if key not in self.reported:
                self.reported.add(key)
                new.append(a)
        return new