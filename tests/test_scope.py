import pytest

from pta.cage.scope import Scope, ScopeError


@pytest.mark.parametrize(
    "cidr",
    [
        "0.0.0.0/0",       # everything
        "10.0.0.0/8",      # wider than /16
        "8.8.8.0/24",      # public
        "100.64.0.0/24",   # CGNAT, not RFC1918
        "127.0.0.0/24",    # loopback
        "169.254.0.0/24",  # link-local
        "224.0.0.0/24",    # multicast
        "10.66.2.1/24",    # host bits set
        "fd00::/64",       # IPv6
        "lab.local",       # hostname
    ],
)
def test_rejects_bad_scope(cidr):
    with pytest.raises(ScopeError):
        Scope([cidr])


def test_rejects_empty_scope():
    with pytest.raises(ScopeError):
        Scope([])


@pytest.fixture
def scope():
    return Scope(["10.66.2.0/24", "192.168.50.0/24"])


def test_accepts_hosts_and_subnets_inside(scope):
    scope.check("10.66.2.10")
    scope.check("192.168.50.254")
    scope.check("10.66.2.0/24")
    scope.check("10.66.2.128/25")


@pytest.mark.parametrize(
    "target",
    [
        "10.66.3.1",          # neighbouring subnet
        "10.66.0.0/16",       # wider than scope
        "8.8.8.8",
        "lab-web",            # hostname: no DNS, ever
        "10.66.2.10 ",        # whitespace tricks
        "10.66.2.10;id",
        "-oN/etc/passwd",
        "::1",
    ],
)
def test_rejects_targets_outside(scope, target):
    with pytest.raises(ScopeError):
        scope.check(target)
