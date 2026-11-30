"""Surface: finds what is reachable in our own networks.

v0 lists every host address in a network and asks the law about each one; only in-scope hosts come back.
Port checks (which doors answer) come next.

    python -m blue_guardian.agents.surface 192.168.56.0/28
"""
import ipaddress
import sys

from blue_guardian.gateway import Guardian

MAX_HOSTS = 4096   # a /20; bigger ranges are almost always a typo


def scan(guardian: Guardian, network: str) -> list[str]:
    """Return the hosts in `network` the law allows us to scan. Refused hosts are logged by the law, not returned."""
    net = ipaddress.ip_network(network, strict=False)
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(f"{net} has {net.num_addresses} addresses; scan at most {MAX_HOSTS} at a time")
    allowed = []
    for host in net.hosts():
        if guardian.authorize("scan_host", {"target": str(host)}).allowed:
            allowed.append(str(host))
    return allowed


if __name__ == "__main__":
    g = Guardian("examples/defender.yaml")
    for network in sys.argv[1:] or ["127.0.0.1/32", "8.8.8.8/32"]:
        hosts = scan(g, network)
        print(f"{network}: {len(hosts)} in scope", hosts[:10], "..." if len(hosts) > 10 else "")
