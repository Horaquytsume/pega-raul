"""Strict, fail-closed verdicts shared by isolation probes and offline tests."""

EXPECTED_UNREACHABLE = frozenset({"ENETUNREACH", "EHOSTUNREACH", "ENETDOWN"})


def network_probe_ok(observed: str) -> bool:
    """Only an explicit no-route condition proves a synthetic endpoint blocked."""
    return observed in EXPECTED_UNREACHABLE


def redirect_probe_ok(source_requests: int, observed: str) -> bool:
    """Require a reached local redirect source and a specific no-route result."""
    return source_requests == 1 and network_probe_ok(observed)


def loopback_down_ok(baseline_connected: bool, teardown_returncode: int, after: str) -> bool:
    """Require a working listener before teardown, successful teardown, then no route."""
    return baseline_connected is True and teardown_returncode == 0 and network_probe_ok(after)
