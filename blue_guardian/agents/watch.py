"""Watch: reads connections (who talked to whom) and flags the ones that shouldn't happen.

v0 knows two things, both from subnets:
  - a connection from outside every zone into a zone is an outsider at the door;
  - a connection between two zones not listed under `flows` is one floor talking to another it shouldn't.
Watch only reads and raises alerts; it takes no action, so it needs nothing from the law yet.

Input is one connection per line, "src -> dst":
    python -m blue_guardian.agents.watch connections.txt
"""
import ipaddress
import sys
from pathlib import Path


def load_zones(policy_file: str) -> tuple[dict, set]:
    """Zones (name -> subnet) and allowed flows from a policy file's `zones:` and `flows:` sections."""
    import yaml
    data = yaml.safe_load(Path(policy_file).read_text("utf-8")) or {}
    zones = {name: ipaddress.ip_network(cidr) for name, cidr in (data.get("zones") or {}).items()}
    flows = {frozenset(pair) for pair in data.get("flows") or []}   # shortcut: a flow is allowed both ways; split by direction once logs say who started it
    return zones, flows


def zone_of(ip, zones: dict) -> str | None:
    return next((name for name, net in zones.items() if ip in net), None)


def check(events, zones: dict, flows: set) -> list[str]:
    """events: (src, dst) pairs of IP strings. Returns one alert line per suspicious connection."""
    alerts = []
    for src, dst in events:
        try:
            s, d = ipaddress.ip_address(src.strip()), ipaddress.ip_address(dst.strip())
        except ValueError:                       # logs are untrusted input: report, don't crash
            alerts.append(f"unreadable connection: {src!r} -> {dst!r}")
            continue
        zs, zd = zone_of(s, zones), zone_of(d, zones)
        if zs is None and zd is not None:
            alerts.append(f"outsider {s} -> {d} ({zd})")
        elif zs and zd and zs != zd and frozenset((zs, zd)) not in flows:
            alerts.append(f"{zs} -> {zd}: {s} -> {d} is not an allowed flow")
    return alerts


if __name__ == "__main__":
    zones, flows = load_zones("examples/defender.yaml")
    if len(sys.argv) > 1:
        lines = Path(sys.argv[1]).read_text("utf-8").splitlines()
        events = [tuple(line.split("->", 1)) for line in lines if "->" in line]
    else:                                        # demo: staff -> server (fine), printer -> server, outsider -> server
        events = [("192.168.56.70", "192.168.56.10"), ("192.168.56.130", "192.168.56.10"), ("45.83.12.7", "192.168.56.10")]
    for alert in check(events, zones, flows) or ["no alerts"]:
        print(alert)
