import signal
import time

from .accounts import AccountMonitor
from ..alerts import Alert, Alerter, Severity
from ..config import load_config
from .fim import FileIntegrityMonitor
from .logwatch import LogMonitor
from .netmon import NetworkMonitor
from .procmon import ProcessMonitor


def build_monitors(cfg):
    monitors = []          # list of (name, monitor, interval_seconds)
    if cfg["fim"]["enabled"]:
        monitors.append(("fim", FileIntegrityMonitor(
            cfg["fim"]["paths"], cfg["fim"]["baseline"]), cfg["fim"]["interval"]))
    if cfg["logs"]["enabled"]:
        monitors.append(("logs", LogMonitor(cfg["logs"]["path"]),
                         cfg["logs"]["interval"]))
    if cfg["proc"]["enabled"]:
        monitors.append(("proc", ProcessMonitor(), cfg["proc"]["interval"]))
    if cfg["net"]["enabled"]:
        monitors.append(("net", NetworkMonitor(), cfg["net"]["interval"]))
    if cfg["accounts"]["enabled"]:
        monitors.append(("accounts", AccountMonitor(),
                         cfg["accounts"]["interval"]))
    return monitors


def run(config_path=None, init_baseline=False, once=False):
    cfg = load_config(config_path)
    alerter = Alerter(cfg["alert_log"], Severity[cfg["min_severity"]])

    if init_baseline:
        n = FileIntegrityMonitor(cfg["fim"]["paths"],
                                 cfg["fim"]["baseline"]).init_baseline()
        print(f"Baseline written to {cfg['fim']['baseline']} ({n} files).")
        return

    monitors = build_monitors(cfg)
    next_run = {name: 0.0 for name, _, _ in monitors}

    stopping = False
    def stop(signum, frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    print(f"HIDS running with modules: {', '.join(n for n, _, _ in monitors)}")
    while not stopping:
        now = time.monotonic()
        for name, monitor, interval in monitors:
            if now < next_run[name]:
                continue
            next_run[name] = now + interval
            try:
                for alert in monitor.check():
                    alerter.emit(alert)
            except Exception as e:            # one broken module != dead HIDS
                alerter.emit(Alert(name, "module_error", Severity.MEDIUM,
                                   f"{type(e).__name__}: {e}"))
        if once:
            break
        time.sleep(0.5)
    print("HIDS stopped.")