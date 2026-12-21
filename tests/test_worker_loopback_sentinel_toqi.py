"""Local-only regression tripwire for the inert worker boundary.

This test invokes only ``visit_site`` and a TCP listener bound to loopback. It
never starts the application worker/browser and makes no external network call.
It proves only that this code path does not contact the local sentinel; it is
not evidence of host/VM isolation or external egress enforcement.
"""

import socket
import threading

import pytest

from bot_isolado import VisitBlocked, visit_site


def test_visit_site_never_connects_to_loopback_canary():
    accepted = threading.Event()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    host, port = listener.getsockname()

    def accept_local_probe():
        try:
            connection, _peer = listener.accept()
        except TimeoutError:
            return
        accepted.set()
        connection.close()

    accept_thread = threading.Thread(target=accept_local_probe, daemon=True)
    accept_thread.start()
    try:
        with pytest.raises(VisitBlocked):
            visit_site(f"http://{host}:{port}/synthetic-only-canary")

        # Keep the canary listening through the bounded interval so a delayed
        # synchronous connect attempt is observable, then verify no TCP arrived.
        accept_thread.join(timeout=1.0)
        assert not accept_thread.is_alive(), "loopback canary did not finish"
        assert not accepted.is_set(), "visit_site connected to the local canary"
    finally:
        listener.close()
        accept_thread.join(timeout=1.0)
