"""Minimal child process for bounded DNS resolution; input/output are JSON over pipes."""
from __future__ import annotations

import ipaddress
import json
import socket
import sys

MAX_INPUT_BYTES = 1024
MAX_ADDRESSES = 64
MAX_OUTPUT_BYTES = 16_384


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        return 2
    try:
        request = json.loads(raw.decode("ascii", errors="strict"))
        if not isinstance(request, dict) or set(request) != {"host", "port"}:
            return 2
        host, port = request["host"], request["port"]
        if not isinstance(host, str) or not host or len(host) > 253:
            return 2
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return 2
    except (UnicodeError, ValueError, TypeError):
        return 2
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        # Any unsupported/overlong answer set fails closed instead of truncating.
        if not records or len(records) > MAX_ADDRESSES:
            return 3
        addresses = []
        for family, socktype, _proto, _canon, sockaddr in records:
            if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
                return 3
            address = sockaddr[0]
            if not isinstance(address, str):
                return 3
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
            addresses.append(parsed.compressed)
    except (OSError, ValueError, IndexError, TypeError):
        return 4
    output = json.dumps({"addresses": addresses}, separators=(",", ":")).encode("ascii")
    if not output or len(output) > MAX_OUTPUT_BYTES:
        return 5
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
