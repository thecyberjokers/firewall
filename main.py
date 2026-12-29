#!/usr/bin/env python3
"""JokerWall - a small host firewall for Linux, built on nftables."""
import argparse
import ipaddress
import json
import os
import select
import shutil
import signal
import subprocess
import sys

TABLE = "inet jokerwall"
DEFAULT_CONFIG = "/etc/jokerwall/rules.json"


def port_value(text):
    """Accept '22' or a range like '8000-8100'."""
    parts = str(text).split("-")
    if len(parts) > 2 or not all(p.isdigit() and 1 <= int(p) <= 65535 for p in parts):
        raise argparse.ArgumentTypeError(f"invalid port: {text}")
    if len(parts) == 2 and int(parts[0]) >= int(parts[1]):
        raise argparse.ArgumentTypeError(f"invalid port range: {text}")
    return "-".join(str(int(p)) for p in parts)


def ip_value(text):
    """Accept an IPv4/IPv6 address or CIDR network."""
    try:
        if "%" in str(text):
            raise ValueError
        return str(ipaddress.ip_network(str(text), strict=False))
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid IP/CIDR: {text}")


def load(path):
    if not os.path.exists(path):
        return {"allow": [], "block": []}
    with open(path) as f:
        data = json.load(f)
    # Validate again: the file may have been edited by hand.
    allow = []
    for r in data.get("allow", []):
        if r["proto"] not in ("tcp", "udp"):
            raise ValueError(f"invalid protocol: {r['proto']}")
        allow.append({"port": port_value(r["port"]), "proto": r["proto"],
                      "from": ip_value(r["from"]) if r.get("from") else None})
    return {"allow": allow, "block": [ip_value(i) for i in data.get("block", [])]}


def save(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def family(net):
    return "ip6" if ":" in net else "ip"


def build_ruleset(data):
    drop_in = [f"        {family(n)} saddr {n} counter drop" for n in data["block"]]
    drop_out = [f"        {family(n)} daddr {n} counter drop" for n in data["block"]]
    allow = []
    for r in data["allow"]:
        src = f"{family(r['from'])} saddr {r['from']} " if r["from"] else ""
        allow.append(f"        {src}{r['proto']} dport {r['port']} counter accept")

    lines = [
        # These two lines make the reload atomic and touch only our table.
        f"table {TABLE}",
        f"delete table {TABLE}",
        f"table {TABLE} {{",
        "    chain input {",
        "        type filter hook input priority 0; policy drop;",
        '        iif "lo" accept',
        *drop_in,
        "        ct state established,related accept",
        "        ct state invalid drop",
        "        meta l4proto { icmp, ipv6-icmp } accept",
        "        udp sport 67 udp dport 68 accept",
        "        udp sport 547 udp dport 546 accept",
        *allow,
        '        limit rate 5/minute log prefix "JOKERWALL-DROP "',
        "        counter",
        "    }",
        "    chain forward {",
        "        type filter hook forward priority 0; policy drop;",
        "    }",
        "    chain output {",
        "        type filter hook output priority 0; policy accept;",
        *drop_out,
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def nft(*args, script=None):
    return subprocess.run(["nft", *args], input=script, text=True, capture_output=True)


def run_script(script):
    result = nft("-f", "-", script=script)
    if result.returncode != 0:
        sys.exit(f"nft error:\n{result.stderr}")


def current_table():
    result = nft("list", "table", *TABLE.split())
    return result.stdout if result.returncode == 0 else None


def apply(data, timeout):
    """Apply rules; roll back unless the user confirms in time."""
    old = current_table()
    restore = f"table {TABLE}\ndelete table {TABLE}\n" + (old or "")
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # survive a dropped SSH session
    run_script(build_ruleset(data))
    confirmed = False
    try:
        print(f"Rules applied. Type 'yes' within {timeout}s to keep them: ", end="", flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        confirmed = bool(ready) and sys.stdin.readline().strip().lower() == "yes"
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        if not confirmed:
            run_script(restore)
    print("Rules kept." if confirmed else "\nNot confirmed. Previous state restored.")


def main():
    p = argparse.ArgumentParser(prog="jokerwall", description="Small nftables firewall")
    p.add_argument("-c", "--config", default=DEFAULT_CONFIG, help="rules file")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("allow", "open an incoming port"), ("deny", "remove an allowed port")):
        s = sub.add_parser(name, help=text)
        s.add_argument("port", type=port_value)
        s.add_argument("--proto", choices=["tcp", "udp"], default="tcp")
        s.add_argument("--from", dest="source", type=ip_value, help="only from this IP/CIDR")
    for name in ("block", "unblock"):
        s = sub.add_parser(name, help=f"{name} an IP or network")
        s.add_argument("ip", type=ip_value)
    sub.add_parser("list", help="show saved rules")
    sub.add_parser("preview", help="print the nftables ruleset without applying")
    s = sub.add_parser("apply", help="apply with auto-rollback")
    s.add_argument("--timeout", type=int, default=30)
    sub.add_parser("load", help="apply without confirmation (for boot)")
    sub.add_parser("status", help="show live rules and counters")
    sub.add_parser("off", help="remove JokerWall rules")
    args = p.parse_args()

    if args.cmd in ("apply", "load", "status", "off"):
        if not shutil.which("nft"):
            sys.exit("nft not found. Install it: sudo apt install nftables")
        if os.geteuid() != 0:
            sys.exit("Root required: run with sudo.")

    try:
        data = load(args.config)
    except (ValueError, KeyError, argparse.ArgumentTypeError) as e:
        sys.exit(f"Bad rules file {args.config}: {e}")

    try:
        if args.cmd == "allow":
            rule = {"port": args.port, "proto": args.proto, "from": args.source}
            if rule not in data["allow"]:
                data["allow"].append(rule)
            save(args.config, data)
            print("Saved. Run 'apply' to activate.")
        elif args.cmd == "deny":
            keep = [r for r in data["allow"] if not (
                r["port"] == args.port and r["proto"] == args.proto
                and (args.source is None or r["from"] == args.source))]
            removed = len(data["allow"]) - len(keep)
            data["allow"] = keep
            save(args.config, data)
            print(f"Removed {removed} rule(s). Run 'apply' to activate.")
        elif args.cmd == "block":
            if args.ip not in data["block"]:
                data["block"].append(args.ip)
            save(args.config, data)
            print("Saved. Run 'apply' to activate.")
        elif args.cmd == "unblock":
            if args.ip not in data["block"]:
                sys.exit(f"{args.ip} is not blocked.")
            data["block"].remove(args.ip)
            save(args.config, data)
            print("Saved. Run 'apply' to activate.")
        elif args.cmd == "list":
            for r in data["allow"]:
                print(f"ALLOW  {r['port']}/{r['proto']}  from {r['from'] or 'anywhere'}")
            for ip in data["block"]:
                print(f"BLOCK  {ip}")
            if not data["allow"] and not data["block"]:
                print("No rules. All unsolicited incoming traffic will be dropped on apply.")
        elif args.cmd == "preview":
            print(build_ruleset(data), end="")
        elif args.cmd == "apply":
            apply(data, args.timeout)
        elif args.cmd == "load":
            run_script(build_ruleset(data))
        elif args.cmd == "status":
            print(current_table() or "JokerWall is not active.")
        elif args.cmd == "off":
            run_script(f"table {TABLE}\ndelete table {TABLE}\n")
            print("JokerWall rules removed.")
    except PermissionError:
        sys.exit("Permission denied: run with sudo.")


if __name__ == "__main__":
    main()
