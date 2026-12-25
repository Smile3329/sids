"""Install SIDS system-wide and run it as systemd services.

    sudo .venv/bin/python install.py              install, enable the HIDS service
    sudo .venv/bin/python install.py --nids       ...and the NIDS service too
    sudo .venv/bin/python install.py --uninstall  remove code and services, keep config/logs/baseline
    sudo .venv/bin/python install.py --uninstall --purge   remove everything

Run it again to upgrade: the code is reinstalled. Your config and baseline are kept.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.dirname(os.path.abspath(__file__))

PREFIX = "/opt/sids"
VENV = os.path.join(PREFIX, "venv")
BIN_LINK = "/usr/local/bin/sids"
CONF_DIR = "/etc/sids"
CONF = os.path.join(CONF_DIR, "sids.toml")
LOG_DIR = "/var/log/sids"
STATE_DIR = "/var/lib/sids"
UNIT_DIR = "/etc/systemd/system"

DEFAULT_CONFIG = f"""\
# SIDS configuration
alert_log = "{LOG_DIR}/alerts.jsonl"
min_severity = "INFO"

[fim]
baseline = "{STATE_DIR}/baseline.json"

[nids]
# iface = "eth0"
# bpf = "not port 22"
"""

UNIT = """\
[Unit]
Description=SIDS {long_name}
After=network.target rsyslog.service

[Service]
ExecStart={venv}/bin/sids {flag} --config {conf}
Restart=always
RestartSec=2
ProtectSystem=full
ReadWritePaths={log_dir} {state_dir}
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
"""

SERVICES = {
    "sids-hids": ("Host-based Intrusion Detection System", "--hids"),
    "sids-nids": ("Network-based Intrusion Detection System", "--nids"),
}


def run(*cmd, check=True):
    print("  $", " ".join(cmd))
    return subprocess.run(cmd, check=check)


def have_systemd():
    return os.path.isdir("/run/systemd/system")


def systemctl(*args, check=True):
    if have_systemd():
        return run("systemctl", *args, check=check)


def unit_path(name):
    return os.path.join(UNIT_DIR, name + ".service")


def make_dir(path, mode):
    os.makedirs(path, exist_ok=True)
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def write_file(path, text, mode):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def install_code():
    print(f"[1/5] Installing the package into {VENV}")

    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy2(os.path.join(SRC, "pyproject.toml"), tmp)
        shutil.copytree(os.path.join(SRC, "sids"), os.path.join(tmp, "sids"), ignore=shutil.ignore_patterns("__pycache__"))
        shutil.rmtree(VENV, ignore_errors=True)
        make_dir(PREFIX, 0o755)
        
        run(sys.executable, "-m", "venv", VENV)
        run(os.path.join(VENV, "bin", "pip"), "install", "--quiet", "--disable-pip-version-check", tmp)

    if os.path.lexists(BIN_LINK):
        os.remove(BIN_LINK)

    os.symlink(os.path.join(VENV, "bin", "sids"), BIN_LINK)
    print(f"  linked {BIN_LINK}")


def install_config():
    print("[2/5] Creating directories and config")

    make_dir(CONF_DIR, 0o755)
    make_dir(LOG_DIR, 0o700)
    make_dir(STATE_DIR, 0o700)

    if os.path.exists(CONF):
        print(f"  keeping existing {CONF}")
    else:
        write_file(CONF, DEFAULT_CONFIG, 0o600)
        print(f"  wrote {CONF}")


def init_baseline():
    print("[3/5] FIM baseline")
    baseline = os.path.join(STATE_DIR, "baseline.json")

    if os.path.exists(baseline):
        print(f"  keeping existing {baseline} (delete it and rerun to re-record)")
    else:
        run(BIN_LINK, "--hids", "--init-baseline", "--config", CONF)


def install_services(enable_nids):
    print("[4/5] systemd units")

    for name, (long_name, flag) in SERVICES.items():
        write_file(unit_path(name), UNIT.format(
            long_name=long_name, flag=flag, venv=VENV, conf=CONF,
            log_dir=LOG_DIR, state_dir=STATE_DIR
            ), 0o644)
        print(f"  wrote {unit_path(name)}")


    print("[5/5] Starting services")
    if not have_systemd():
        print("  systemd is not running here: start it yourself with `sudo sids --hids -c /etc/sids/sids.toml`")
        return
    
    systemctl("daemon-reload")
    wanted = ["sids-hids"] + (["sids-nids"] if enable_nids else [])
    for name in wanted:
        systemctl("enable", name)
        systemctl("restart", name)


def uninstall(purge):
    print("Removing SIDS")

    for name in SERVICES:
        systemctl("disable", "--now", name, check=False)
        if os.path.exists(unit_path(name)):
            os.remove(unit_path(name))

    systemctl("daemon-reload")
    if os.path.islink(BIN_LINK):
        os.remove(BIN_LINK)

    shutil.rmtree(PREFIX, ignore_errors=True)

    if purge:
        for path in (CONF_DIR, LOG_DIR, STATE_DIR):
            shutil.rmtree(path, ignore_errors=True)

        print("Removed code, services, config, logs and baseline.")
    else:
        print(f"Removed code and services. Kept {CONF_DIR}, {LOG_DIR} and {STATE_DIR} (use --purge to delete them).")


def main():
    parser = argparse.ArgumentParser(description="Install SIDS as a system program and systemd services.")
    parser.add_argument("--nids", action="store_true", help="also enable and start the NIDS service")
    parser.add_argument("--uninstall", action="store_true", help="remove SIDS")
    parser.add_argument("--purge", action="store_true", help="with --uninstall: also delete config, logs and baseline")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Run this as root: sudo .venv/bin/python install.py")
    if sys.version_info < (3, 11):
        sys.exit(f"SIDS needs Python 3.11+ (tomllib); this is {sys.version.split()[0]}. "
                 "Use: sudo .venv/bin/python install.py")

    os.umask(0o022)

    if args.uninstall:
        uninstall(args.purge)
        return

    install_code()
    install_config()
    init_baseline()
    install_services(args.nids)
    print("\nDone. Try: sids --version   |   systemctl status sids-hids   |   journalctl -u sids-hids -f")


if __name__ == "__main__":
    main()
