"""Offline regressions for strict HTTP body framing and deadlines."""
from __future__ import annotations
import socket
import threading
import time
from pathlib import Path
import pytest
import urllib3
ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / 'backend'))
import feed_seguro as fs


def fetch_raw(monkeypatch, response, timeout=5.0, drip=0.0):
  """Serve one raw local response; production DNS/pinning remains untouched."""
  listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  listener.bind(('127.0.0.1', 0))
  listener.listen(1)
  port = listener.getsockname()[1]
  errors = []

  def serve():
    try:
      conn, _ = listener.accept()
      with conn:
        conn.settimeout(2)
        request = bytearray()
        while b'\r\n\r\n' not in request:
          chunk = conn.recv(4096)
          if not chunk:
            return
          request.extend(chunk)
        if drip:
          head, body = response.split(b'\r\n\r\n', 1)
          conn.sendall(head + b'\r\n\r\n')
          for byte in body:
            conn.sendall(bytes((byte,)))
            time.sleep(drip)
        else:
          conn.sendall(response)
    except (OSError, ConnectionError) as exc:
      errors.append(exc)
    finally:
      listener.close()

  thread = threading.Thread(target=serve, daemon=True)
  thread.start()
  # Test-only loopback destination substitution. Public DNS checks and production
  # pinning are not changed; _bounded_fetch still exercises urllib3 over TCP.
  monkeypatch.setattr(fs, '_pinned_pool', lambda *args: urllib3.HTTPConnectionPool(
      '127.0.0.1', port=port, maxsize=1, block=True, retries=False,
      timeout=urllib3.Timeout(connect=1, read=1)))
  parts = ('http', 'feed.example.org', port, '/', 'feed.example.org')
  result = fs._bounded_fetch(parts, '127.0.0.1', time.monotonic() + timeout)
  thread.join(timeout=2)
  assert not thread.is_alive()
  return result


def raw(headers, body):
  return b'HTTP/1.1 200 OK\r\n' + headers + b'Connection: close\r\n\r\n' + body


def test_complete_content_length_finishes_without_an_extra_socket_read(monkeypatch):
  body = b'a' * 13719
  result = fetch_raw(monkeypatch, raw(b'Content-Length: 13719\r\n', body))
  assert result == body


def test_truncated_content_length_fails_closed(monkeypatch):
  assert fetch_raw(monkeypatch, raw(b'Content-Length: 20\r\n', b'too short')) == b''


@pytest.mark.parametrize('body', [
  b'5\r\nhello\r\n0\r\n\r\n',
  b'5\r\nhello\r\n',
  b'5\r\nhello\r\n0\r\n',
  b'5;@@\r\nhello\r\n0\r\n\r\n',
])
def test_chunked_is_rejected_even_when_complete(monkeypatch, body):
  assert fetch_raw(monkeypatch, raw(b'Transfer-Encoding: chunked\r\n', body)) == b''


@pytest.mark.parametrize('headers,body', [
  (b'Content-Length: 5\r\nTransfer-Encoding: chunked\r\n', b'0\r\n\r\n'),
  (b'Transfer-Encoding: gzip\r\n', b'test'),
  (b'Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n', b'0\r\n\r\n'),
  (b'Content-Length: 5\r\nContent-Length: 6\r\n', b'hello'),
  (b'Content-Length: nope\r\n', b'x'),
  (f'Content-Length: {fs.MAX_RESPONSE_BYTES + 1}\r\n'.encode(), b''),
])
def test_ambiguous_or_unsupported_framing_is_rejected(monkeypatch, headers, body):
  assert fetch_raw(monkeypatch, raw(headers, body)) == b''


def test_oversized_unknown_length_body_is_rejected(monkeypatch):
  body = b'x' * (fs.MAX_RESPONSE_BYTES + 1)
  assert fetch_raw(monkeypatch, raw(b'', body)) == b''


def test_slow_drip_cannot_outlive_total_deadline(monkeypatch):
  response = raw(b'Content-Length: 4\r\n', b'abcd')
  started = time.monotonic()
  assert fetch_raw(monkeypatch, response, timeout=0.22, drip=0.09) == b''
  assert time.monotonic() - started < 1.0
