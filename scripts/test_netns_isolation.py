#!/usr/bin/env python3
"""Positive/negative network-namespace checks using loopback only.

Never resolves names or contacts non-local addresses/services. The negative
control is a temporary listener bound to host 127.0.0.1; the namespace must
not be able to reach it, while a separate in-namespace loopback listener must
work as a positive control.
"""
import errno
import json
import os
import socket
import subprocess
import sys
import threading


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def connect_to(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1.5):
        pass


def check_inside(host_port, host_ns):
    inside_ns = os.readlink("/proc/self/ns/net")
    require(inside_ns != host_ns, "network namespace ID did not change")

    # A new network namespace must have no attached external interfaces/routes.
    names = {name for _, name in socket.if_nameindex()}
    require(names == {"lo"}, "unexpected interfaces in namespace: %r" % sorted(names))
    for family in ("-4", "-6"):
        result = subprocess.run(["ip", family, "route", "show", "default"],
                                check=True, capture_output=True, text=True)
        require(not result.stdout.strip(), "default route exists in namespace: %s" % family)

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True,
                   capture_output=True, text=True)

    # Positive control: this namespace can use its own loopback stack.
    local = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    local.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    local.bind(("127.0.0.1", 0))
    local.listen(1)
    local.settimeout(2)
    local_port = local.getsockname()[1]
    accepted = threading.Event()

    def accept_local():
        try:
            conn, _ = local.accept()
            conn.close()
            accepted.set()
        except OSError:
            pass

    thread = threading.Thread(target=accept_local, daemon=True)
    thread.start()
    try:
        connect_to(local_port)
        require(accepted.wait(2), "namespace loopback positive control was not accepted")
    finally:
        local.close()
        thread.join(timeout=1)

    # Negative control: same 127.0.0.1 address, but a host-only listener.
    # ECONNREFUSED is expected with an isolated, up loopback and no such local
    # listener; successful connect means the namespace reached the host sentinel.
    try:
        connect_to(host_port)
    except OSError as exc:
        require(exc.errno == errno.ECONNREFUSED, "negative control failed unexpectedly: %s" % exc)
        observed = "ECONNREFUSED"
    else:
        raise RuntimeError("namespace reached the host-only loopback sentinel")

    return {"namespace_id_changed": True, "interfaces": sorted(names),
            "default_routes": 0, "namespace_loopback_positive": "PASS",
            "host_loopback_negative": observed}


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--inside":
        try:
            result = check_inside(int(sys.argv[2]), sys.argv[3])
            print(json.dumps({"status": "PASS", "checks": result}, sort_keys=True))
            return 0
        except Exception as exc:
            print(json.dumps({"status": "FAIL", "error": str(exc)}, sort_keys=True))
            return 1

    if len(sys.argv) != 1:
        print("usage: test_netns_isolation.py", file=sys.stderr)
        return 2

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    host_port = listener.getsockname()[1]
    host_ns = os.readlink("/proc/self/ns/net")
    seen = threading.Event()
    stop = threading.Event()

    def accept_host():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
                conn.close()
                seen.set()
            except socket.timeout:
                continue
            except OSError:
                return

    thread = threading.Thread(target=accept_host, daemon=True)
    thread.start()
    try:
        # Verify sentinel is live/reachable before the negative control.
        connect_to(host_port)
        require(seen.wait(2), "host loopback positive control was not accepted")
        command = ["sudo", "unshare", "--net", "--fork", sys.executable,
                   os.path.abspath(__file__), "--inside", str(host_port), host_ns]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=15)
        if completed.stdout:
            print(completed.stdout, end="")
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, end="")
        require(completed.returncode == 0,
                "isolated namespace probe exited %d" % completed.returncode)
        print(json.dumps({"status": "PASS", "host_loopback_positive": "PASS",
                          "namespace": json.loads(completed.stdout)}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "error": str(exc)}, sort_keys=True))
        return 1
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=1)


if __name__ == "__main__":
    raise SystemExit(main())
