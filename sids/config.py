import tomllib

DEFAULTS = {
    "alert_log": "alerts.jsonl",
    "min_severity": "INFO",
    "fim": {
        "enabled": True, 
        "interval": 60, 
        "baseline": "baseline.json",
        "paths": [
            "/etc/passwd", 
            "/etc/shadow", 
            "/etc/group",
            "/etc/sudoers", 
            "/etc/sudoers.d", 
            "/etc/ssh",
            "/etc/crontab", 
            "/etc/cron.d", 
            "/root/.ssh"
        ]
    },
    "logs": {
        "enabled": True, 
        "interval": 2, 
        "path": "/var/log/auth.log"
    },
    "proc": {
        "enabled": True, 
        "interval": 5
    },
    "net": {
        "enabled": True, 
        "interval": 10
    },
    "accounts": {
        "enabled": True, 
        "interval": 60
    },
    "nids": {
        "iface": None,                 # None = scapy's default interface
        "bpf": "",                     # kernel-side filter, e.g. "not port 22"
        "portscan": {
            "enabled": True, 
            "ports_threshold": 20,
            "hosts_threshold": 10, 
            "window": 10, 
            "cooldown": 60
        },
        "synflood": {
            "enabled": True, 
            "threshold": 200, 
            "window": 1,
            "cooldown": 30
        },
        "arp": {
            "enabled": True, 
            "max_ips_per_mac": 3, 
            "cooldown": 60
        },
        "dns": {
            "enabled": True, 
            "blocklist": [], 
            "entropy_threshold": 3.5,
            "min_label_len": 20, 
            "unique_threshold": 30, 
            "window": 60,
            "cooldown": 300
        },
        "signatures": {
            "enabled": True, 
            "extra_rules": [], 
            "cooldown": 10
        },
    },
}


def merge(defaults: dict, override: dict) -> dict:
    out = dict(defaults)

    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = v
    
    return out


def load_config(path=None) -> dict:
    if path is None:
        return DEFAULTS
    
    with open(path, "rb") as f:
        return merge(DEFAULTS, tomllib.load(f))