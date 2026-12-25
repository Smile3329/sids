import argparse
import os

from . import __version__


def is_root():
    return os.geteuid() == 0


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(prog="sids", description="Run the HIDS and NIDS modules.")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-H", "--hids", action="store_true", help="Run the Host-based Intrusion Detection System.")
    parser.add_argument("-n", "--nids", action="store_true", help="Run the Network-based Intrusion Detection System.")
    parser.add_argument("-c", "--config", help="Path to a TOML config file.")
    parser.add_argument("--init-baseline", action="store_true", help="(HIDS) record the trusted state of watched files and exit.")
    parser.add_argument("--once", action="store_true", help="(HIDS) run every check once and exit.")
    parser.add_argument("-i", "--iface", help="(NIDS) network interface to sniff, e.g. eth0 or lo.")
    parser.add_argument("-r", "--pcap", help="(NIDS) analyze a capture file instead of live traffic.")
    return parser.parse_args(argv)


SYSTEM_CONFIG = "/etc/sids/sids.toml"     # written by install.py


def main(argv=None):
    args = parse_arguments(argv)
    status = 0

    if args.config is None and os.path.exists(SYSTEM_CONFIG):
        args.config = SYSTEM_CONFIG

    if args.hids:
        if not is_root():
            print("Error: HIDS must run as root to read /etc/shadow, /var/log/auth.log and other processes' /proc entries.")
            status = 1
        else:
            from . import hids
            hids.run(args.config, args.init_baseline, args.once)

    if args.nids:
        if not args.pcap and not is_root():
            print("Error: live capture needs root (raw sockets). Use sudo, or analyze a file with --pcap.")
            status = 1
        else:
            from . import nids          # imported here: loading scapy takes about a second
            nids.run(args.config, args.pcap, args.iface)

    if not (args.hids or args.nids):
        print("No modules specified. Use --hids or --nids to run a specific module.")
        status = 2

    return status
