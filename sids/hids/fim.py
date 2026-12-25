import hashlib
import json
import os
import stat

from ..alerts import Alert, Severity

CRITICAL_FILES = {"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/group"}


def hash_file(path: str, chunk_size=65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def file_record(path: str) -> dict:
    st = os.lstat(path)                      # lstat: don't follow symlinks
    rec = {"mode": stat.filemode(st.st_mode), "uid": st.st_uid,
           "gid": st.st_gid, "size": st.st_size, "inode": st.st_ino,
           "mtime": st.st_mtime, "ctime": st.st_ctime}
    if stat.S_ISREG(st.st_mode):
        rec["sha256"] = hash_file(path)
    elif stat.S_ISLNK(st.st_mode):
        rec["target"] = os.readlink(path)
    return rec


def walk(paths: list[str]):
    for p in paths:
        if os.path.isfile(p) or os.path.islink(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                for name in files:
                    yield os.path.join(root, name)


def build_snapshot(paths: list[str]) -> dict:
    snap = {}
    for path in walk(paths):
        try:
            snap[path] = file_record(path)
        except (PermissionError, FileNotFoundError) as e:
            snap[path] = {"error": type(e).__name__}
    return snap


def save_baseline(snapshot: dict, baseline_path: str):
    tmp = baseline_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(snapshot, f, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, baseline_path)


def load_baseline(baseline_path: str) -> dict:
    with open(baseline_path) as f:
        return json.load(f)


IGNORED_FIELDS = {"mtime", "ctime"}


def severity_for(path: str) -> Severity:
    return Severity.CRITICAL if path in CRITICAL_FILES else Severity.HIGH


def compare(baseline: dict, current: dict) -> list[Alert]:
    alerts = []
    for path in current.keys() - baseline.keys():
        alerts.append(Alert("fim", "file_added", severity_for(path),
                            f"New file: {path}", {"path": path}))
    for path in baseline.keys() - current.keys():
        alerts.append(Alert("fim", "file_removed", severity_for(path),
                            f"File removed: {path}", {"path": path}))
    for path in baseline.keys() & current.keys():
        old, new = baseline[path], current[path]
        changed = {k for k in old.keys() | new.keys()
                   if old.get(k) != new.get(k)} - IGNORED_FIELDS
        if changed:
            alerts.append(Alert(
                "fim", "file_modified", severity_for(path),
                f"{path} changed: {', '.join(sorted(changed))}",
                {"path": path,
                 "changes": {k: [old.get(k), new.get(k)] for k in changed}}))
    return alerts


def _key(alert: Alert) -> tuple:
    return (alert.rule, alert.details["path"],
            json.dumps(alert.details.get("changes"), sort_keys=True))


class FileIntegrityMonitor:
    def __init__(self, paths: list[str], baseline_path: str):
        self.paths = paths
        self.baseline_path = baseline_path
        self.already_reported = set()

    def init_baseline(self):
        snap = build_snapshot(self.paths)
        save_baseline(snap, self.baseline_path)
        return len(snap)

    def check(self):
        alerts = compare(load_baseline(self.baseline_path),
                         build_snapshot(self.paths))
        
        fresh = [a for a in alerts if _key(a) not in self.already_reported]
        self.already_reported = {_key(a) for a in alerts}
        return fresh