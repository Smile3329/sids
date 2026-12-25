import os

from ..alerts import Alert, Severity

SUSPICIOUS_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish"}
SUSPICIOUS_CMDLINES = [
    ("/dev/tcp/", "bash /dev/tcp redirection (reverse shell)"),
    ("nc -e", "netcat executing a program"),
    ("ncat -e", "ncat executing a program"),
    ("socat exec:", "socat executing a program"),
    ("base64 -d", "decoding base64 payload"),
]


def read_proc(pid: int) -> dict | None:
    base = f"/proc/{pid}"

    try:
        with open(f"{base}/cmdline", "rb") as f:
            cmdline = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
        
        with open(f"{base}/comm") as f:
            comm = f.read().strip()

        uid = None
        with open(f"{base}/status") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        
        try:
            exe = os.readlink(f"{base}/exe")
        except (PermissionError, FileNotFoundError):
            exe = None
    except (FileNotFoundError, ProcessLookupError):
        return None
    
    return {"pid": pid, "comm": comm, "cmdline": cmdline, "exe": exe, "uid": uid}


def stdio_is_socket(pid: int) -> bool:
    for fd in (0, 1):
        try:
            if os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
                return True
        except (FileNotFoundError, PermissionError):
            pass
    return False


def list_processes() -> dict[int, dict]:
    procs = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            info = read_proc(int(entry))
            if info:
                procs[info["pid"]] = info
    return procs


def inspect(proc: dict) -> list[Alert]:
    alerts = []
    exe, cmd = proc["exe"] or "", proc["cmdline"].lower()
    who = f"pid {proc['pid']} ({proc['comm']}, uid {proc['uid']})"

    if exe.endswith(" (deleted)"):
        alerts.append(Alert("proc", "deleted_binary", Severity.HIGH,
                            f"{who} runs a deleted binary: {exe}", proc))
        
    if exe.startswith(SUSPICIOUS_DIRS):
        alerts.append(Alert("proc", "exec_from_tmp", Severity.HIGH,
                            f"{who} runs from a world-writable dir: {exe}", proc))
        
    if proc["comm"] in SHELLS and stdio_is_socket(proc["pid"]):
        alerts.append(Alert("proc", "reverse_shell", Severity.CRITICAL,
                            f"{who} is a shell wired to a network socket", proc))
        
    for needle, why in SUSPICIOUS_CMDLINES:
        if needle in cmd:
            alerts.append(Alert("proc", "suspicious_cmdline", Severity.HIGH,
                                f"{who}: {why}: {proc['cmdline'][:120]}", proc))
            
    return alerts


class ProcessMonitor:
    def __init__(self):
        self.seen = {}

    def check(self) -> list[Alert]:
        alerts = []
        current_procs = list_processes()

        for pid, proc in current_procs.items():
            ident = (proc["comm"], proc["exe"])
            if self.seen.get(pid) != ident:
                alerts += inspect(proc)

        self.seen = {pid: (proc["comm"], proc["exe"]) for pid, proc in current_procs.items()}
        return alerts