"""The networks rule and the first two defender agents: the law keeps agents inside scope (no target, a bad target or an
out-of-scope target is a block), Surface returns only in-scope hosts, Watch flags outsiders and floor-to-floor traffic."""
from pathlib import Path

import pytest

from blue_guardian.agents import surface, watch
from blue_guardian.gateway import Guardian, run_policy_tests
from blue_guardian.policy import Policy

DEFENDER = Path(__file__).resolve().parent.parent / "examples" / "defender.yaml"
POLICY = {"tools": {"scan_host": {"networks": ["127.0.0.1/32", "192.168.56.0/24"]}}}


def test_networks_rule():
    g = Guardian(POLICY)
    assert g.authorize("scan_host", {"target": "127.0.0.1"}).allowed
    assert g.authorize("scan_host", {"target": "192.168.56.200"}).allowed
    assert not g.authorize("scan_host", {"target": "8.8.8.8"}).allowed
    assert not g.authorize("scan_host", {"target": "192.168.57.1"}).allowed
    assert not g.authorize("scan_host", {"target": "not-an-ip"}).allowed
    assert not g.authorize("scan_host", {}).allowed                        # no target = block, not a free pass


def test_defender_policy_tests_pass():
    assert run_policy_tests(Policy.load(str(DEFENDER))) == []


def test_surface_only_returns_hosts_in_scope():
    g = Guardian(POLICY)
    assert surface.scan(g, "192.168.56.0/30") == ["192.168.56.1", "192.168.56.2"]
    assert surface.scan(g, "8.8.8.0/30") == []
    with pytest.raises(ValueError):
        surface.scan(g, "10.0.0.0/8")


def test_watch_flags_outsiders_and_wrong_floors():
    zones, flows = watch.load_zones(str(DEFENDER))
    alerts = watch.check([("192.168.56.70", "192.168.56.10"),     # staff -> server: allowed flow
                          ("192.168.56.130", "192.168.56.10"),    # printer -> server: not allowed
                          ("45.83.12.7", "192.168.56.10"),        # outsider -> server
                          ("garbage", "192.168.56.10")], zones, flows)
    assert len(alerts) == 3
    assert "lab-printers -> lab-servers" in alerts[0]
    assert alerts[1].startswith("outsider 45.83.12.7")
    assert alerts[2].startswith("unreadable")
