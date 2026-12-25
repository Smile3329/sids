import os
import socket
import struct

from ..alerts import Alert, Severity

TCP_LISTEN = "0A"

def hex_to_addr(hex_addr: str, family: int) -> tuple[str, int]:
    ip_hex, port_hex = hex_addr.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)

    if family == socket.AF_INET:
        raw = raw[::-1]
    else:
        raw = b"".join(struct.pack(">I", w) for w in struct.unpack("<4I", raw))

    return socket.inet_ntop(family, raw), port


def listening_sockets() -> dict:
    socks = {}
    for path, family in (("/proc/net/tcp", socket.AF_INET), ("/proc/net/tcp6", socket.AF_INET6)):
        try:
            with open(path) as f:
                next(f)
                for line in f:
                    cols = line.split()

                    if cols[3] != TCP_LISTEN:
                        continue

                    ip, port = hex_to_addr(cols[1], family)
                    socks[(ip, port)] = {
                                            "ip": ip, 
                                            "port": port,
                                            "uid": int(cols[7]), 
                                            "inode": cols[9]
                                        }
        except FileNotFoundError:
            pass

    return socks


def inode_to_process(inode: str) -> tuple:
    target = f"socket:[{inode}]"

    for pid in filter(str.isdigit, os.listdir("/proc")):
        fd_dir = f"/proc/{pid}/fd"

        try:
            for fd in os.listdir(fd_dir):
                if os.readlink(f"{fd_dir}/{fd}") == target:
                    with open(f"/proc/{pid}/comm") as f:
                        return int(pid), f.read().strip()
        except (PermissionError, FileNotFoundError):
            continue

    return None, None


class NetworkMonitor:
    def __init__(self):
        self.baseline = None

    def check(self) -> list[Alert]:
        current = listening_sockets()
        alerts = []

        if self.baseline is not None:
            for key in current.keys() - self.baseline.keys():
                stamp = current[key]
                pid, comm = inode_to_process(stamp["inode"])
                stamp.update(pid=pid, comm=comm)
                exposed = stamp["ip"] not in ("127.0.0.1", "::1")
                alerts.append(Alert(
                    "net", 
                    "new_listener",
                    Severity.HIGH if exposed else Severity.MEDIUM,
                    f"New listening port {stamp['ip']}:{stamp['port']} "
                    f"by {comm or '?'} (pid {pid}, uid {stamp['uid']})", 
                    stamp
                ))
                
            for key in self.baseline.keys() - current.keys():
                alerts.append(Alert(
                    "net", 
                    "listener_closed", 
                    Severity.INFO,
                    f"Port closed: {key[0]}:{key[1]}"
                ))
                
        self.baseline = current
        return alerts