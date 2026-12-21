"""Strict, fail-closed verdicts shared by isolation probes and offline tests."""

EXPECTED_UNREACHABLE = frozenset({"ENETUNREACH", "EHOSTUNREACH", "ENETDOWN"})


def network_probe_ok(observed: str) -> bool:
    """Only an explicit no-route condition proves a synthetic endpoint blocked."""
    return observed in EXPECTED_UNREACHABLE


def redirect_control_ok(source_requests: int, final_requests: int, final_status: int) -> bool:
    """Require the local source and final endpoint to prove redirect following."""
    return source_requests == 1 and final_requests == 1 and final_status == 200


def redirect_probe_ok(source_requests: int, observed: str) -> bool:
    """Require a reached local redirect source and a specific no-route result."""
    return source_requests == 1 and network_probe_ok(observed)


def loopback_down_ok(baseline_connected: bool, teardown_returncode: int,
                     interface_down: bool, after: str) -> bool:
    """Require same live listener baseline, successful link-down, state and no route."""
    return (baseline_connected is True and teardown_returncode == 0
            and interface_down is True and network_probe_ok(after))


def exit_code(statuses) -> int:
    """Fail closed: failures/unknown=2, required partial checks=3, else success."""
    statuses = set(statuses)
    if statuses - {"OK", "NÃO_TESTADO", "PARCIAL", "FALHA"}:
        return 2
    if "FALHA" in statuses:
        return 2
    if "PARCIAL" in statuses:
        return 3
    return 0
