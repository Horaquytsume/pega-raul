from __future__ import annotations
import ipaddress
import json
import os
import re
import select
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
import urllib3
from feed_framing import read_bounded
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import Timeout
MAX_URL_LENGTH = 2048
MAX_FEEDS = 10
MAX_RESPONSE_BYTES = 1048576
MAX_LINE_BYTES = 4096
MAX_LINES = 5000
MAX_OUTPUT_URLS = 100
FETCH_TOTAL_SECONDS = 12.0
CONNECT_TIMEOUT_SECONDS = 4.0
READ_TIMEOUT_SECONDS = 3.0
MAX_LIMIT = 100
DNS_TIMEOUT_SECONDS = 2.0
MAX_DNS_OUTPUT_BYTES = 16384
MAX_DNS_ADDRESSES = 64
_DNS_SLOTS = threading.BoundedSemaphore(4)
_DNS_WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dns_worker.py')
MIN_INTERVAL_SECONDS = 30
MAX_INTERVAL_SECONDS = 86400


class FeedFetchError(Exception):
  """Feed fetch failed; intentionally contains no source or URL details."""

  def __init__(self):
    super().__init__("feed indisponível ou inválido")

_BLOCKED_SUFFIXES = ('.localhost', '.local', '.internal', '.lan', '.home', '.test', '.invalid', '.example', '.onion')
_NUMERIC_LABEL = re.compile('(?:0x[0-9a-f]+|[0-9]+)', re.I)

def _is_public_ip(value: str) -> bool:
  try:
    ip = ipaddress.ip_address(value.split('%', 1)[0])
  except ValueError:
    return False
  return bool(ip.is_global and (not (ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)))

def _valid_hostname(host: str) -> bool:
  host = host.rstrip('.').lower()
  if not host or '%' in host or host == 'localhost' or any((host == s[1:] or host.endswith(s) for s in _BLOCKED_SUFFIXES)):
    return False
  if _is_public_ip(host):
    return True
  if all((_NUMERIC_LABEL.fullmatch(label) for label in host.split('.'))):
    return False
  try:
    ascii_host = host.encode('idna').decode('ascii')
  except UnicodeError:
    return False
  labels = ascii_host.split('.')
  return len(ascii_host) <= 253 and len(labels) >= 2 and all((label and len(label) <= 63 and re.fullmatch('[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label) for label in labels))

def _parse_url(value: str):
  if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH or any((ord(c) < 33 or ord(c) == 127 for c in value)):
    return None
  try:
    p = urlsplit(value)
    scheme = p.scheme.lower()
    if scheme not in ('http', 'https') or not p.hostname or p.username is not None or (p.password is not None):
      return None
    port = p.port if p.port is not None else 443 if scheme == 'https' else 80
    host = p.hostname
    if not 1 <= port <= 65535 or not _valid_hostname(host):
      return None
    try:
      ip_literal = ipaddress.ip_address(host)
      wire_host = ip_literal.compressed
      authority_host = f'[{wire_host}]' if ip_literal.version == 6 else wire_host
    except ValueError:
      wire_host = host.encode('idna').decode('ascii')
      authority_host = wire_host
    if '\\' in p.netloc or '@' in p.netloc:
      return None
    path = p.path or '/'
    if not path.startswith('/') or '\r' in path or '\n' in path:
      return None
    target = path + ('?' + p.query if p.query else '')
    if len(target) > MAX_URL_LENGTH:
      return None
    port_suffix = f':{p.port}' if p.port is not None else ''
    host_header = p.netloc if p.netloc.isascii() else authority_host + port_suffix
    return (scheme, wire_host, port, target, host_header)
  except (ValueError, UnicodeError):
    return None

def _parse_offline_candidate(value: str):
  """Validate a listed URL without resolving it; candidates are not safe fetch targets."""
  parts = _parse_url(value)
  if parts is None:
    return None
  host = parts[1].rstrip('.').lower()
  # _parse_url rejects the private-use suffixes in _BLOCKED_SUFFIXES. .arpa is
  # also reserved, but is intentionally checked here so default feed behavior
  # remains unchanged.
  if host == 'arpa' or host.endswith('.arpa'):
    return None
  return parts

def _resolver_environment() -> dict[str, str]:
  allowed = ('LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'RES_OPTIONS', 'LOCALDOMAIN', 'HOSTALIASES', 'RESOLV_HOST_CONF')
  env = {key: os.environ[key] for key in allowed if key in os.environ}
  env['PYTHONIOENCODING'] = 'utf-8'
  return env

def _kill_and_reap(proc: subprocess.Popen) -> None:
  try:
    if proc.poll() is None:
      proc.kill()
  except (OSError, ProcessLookupError):
    pass
  try:
    proc.wait()
  except (OSError, ChildProcessError):
    pass

def _run_dns_worker(host: str, port: int, deadline: float) -> list[str] | None:
  proc = None
  try:
    if time.monotonic() >= deadline:
      return None
    proc = subprocess.Popen([os.path.abspath(sys.executable), _DNS_WORKER_PATH], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, env=_resolver_environment(), bufsize=0)
    if time.monotonic() >= deadline:
      return None
    payload = json.dumps({'host': host, 'port': port}, separators=(',', ':')).encode('ascii')
    proc.stdin.write(payload)
    proc.stdin.close()
    output = bytearray()
    fd = proc.stdout.fileno()
    while True:
      remaining = deadline - time.monotonic()
      if remaining <= 0:
        return None
      readable, _, _ = select.select([fd], [], [], remaining)
      if not readable:
        return None
      room = MAX_DNS_OUTPUT_BYTES + 1 - len(output)
      chunk = os.read(fd, min(4096, room))
      if not chunk:
        break
      output.extend(chunk)
      if len(output) > MAX_DNS_OUTPUT_BYTES:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
      return None
    try:
      exit_code = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
      return None
    if exit_code != 0 or not output:
      return None
    try:
      message = json.loads(output.decode('utf-8', errors='strict'))
    except (UnicodeError, ValueError, TypeError):
      return None
    if not isinstance(message, dict) or set(message) != {'addresses'}:
      return None
    addresses = message['addresses']
    if not isinstance(addresses, list) or not 1 <= len(addresses) <= MAX_DNS_ADDRESSES:
      return None
    normalized = []
    for address in addresses:
      if not isinstance(address, str):
        return None
      try:
        ip = ipaddress.ip_address(address)
      except ValueError:
        return None
      if ip.compressed != address:
        return None
      normalized.append(ip.compressed)
    if time.monotonic() >= deadline:
      return None
    return normalized
  except (OSError, ValueError, TypeError, BrokenPipeError, subprocess.SubprocessError):
    return None
  finally:
    if proc is not None:
      _kill_and_reap(proc)
      try:
        proc.stdout.close()
      except (AttributeError, OSError):
        pass
      try:
        proc.stdin.close()
      except (AttributeError, OSError):
        pass

def resolve_public_addresses(host: str, port: int, deadline: float | None=None) -> list[str]:
  try:
    literal = ipaddress.ip_address(host)
    addresses = [literal.compressed]
  except ValueError:
    now = time.monotonic()
    end = now + DNS_TIMEOUT_SECONDS if deadline is None else min(now + DNS_TIMEOUT_SECONDS, deadline)
    remaining = end - now
    if remaining <= 0 or not _DNS_SLOTS.acquire(timeout=remaining):
      return []
    try:
      answers = _run_dns_worker(host, port, end)
    finally:
      _DNS_SLOTS.release()
    if not answers:
      return []
    addresses = answers
  if not addresses or len(addresses) > MAX_DNS_ADDRESSES or any((not _is_public_ip(address) for address in addresses)):
    return []
  return list(dict.fromkeys(addresses))

def _pinned_pool(scheme: str, host: str, port: int, address: str):
  address_ip = ipaddress.ip_address(address)
  sockaddr = (address_ip.compressed, port, 0, 0) if address_ip.version == 6 else (address_ip.compressed, port)
  family = socket.AF_INET6 if address_ip.version == 6 else socket.AF_INET

  def connect_pinned(timeout, socket_options):
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
      sock.settimeout(timeout)
      for option in socket_options or ():
        sock.setsockopt(*option)
      sock.connect(sockaddr)
      return sock
    except BaseException:
      sock.close()
      raise

  class PinnedHTTPConnection(HTTPConnection):

    def _new_conn(self):
      return connect_pinned(self.timeout, self.socket_options)

  class PinnedHTTPSConnection(HTTPSConnection):

    def _new_conn(self):
      return connect_pinned(self.timeout, self.socket_options)
  if scheme == 'https':

    class Pool(HTTPSConnectionPool):
      ConnectionCls = PinnedHTTPSConnection
    return Pool(host, port=port, maxsize=1, block=True, retries=False, timeout=Timeout(connect=CONNECT_TIMEOUT_SECONDS, read=READ_TIMEOUT_SECONDS), assert_hostname=host, server_hostname=host)

  class Pool(HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection
  return Pool(host, port=port, maxsize=1, block=True, retries=False, timeout=Timeout(connect=CONNECT_TIMEOUT_SECONDS, read=READ_TIMEOUT_SECONDS))

def _set_read_timeout(response, seconds: float) -> bool:
  try:
    conn = getattr(response, '_connection', None)
    sock = getattr(conn, 'sock', None) if conn is not None else None
    if sock is None:
      fp = getattr(getattr(response, '_fp', None), 'fp', None)
      raw = getattr(fp, 'raw', None)
      sock = getattr(raw, '_sock', None)
    if sock is None:
      return False
    sock.settimeout(max(0.001, seconds))
    return True
  except (AttributeError, OSError, ValueError):
    return False

def _bounded_fetch(parts, address: str, deadline: float, strict: bool=False) -> bytes:
  scheme, host, port, target, host_header = parts
  pool = response = None
  try:
    pool = _pinned_pool(scheme, host, port, address)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
      if strict:
        raise FeedFetchError()
      return b''
    pool.timeout = Timeout(total=remaining, connect=min(CONNECT_TIMEOUT_SECONDS, remaining), read=min(READ_TIMEOUT_SECONDS, remaining))
    response = pool.urlopen('GET', target, headers={'Host': host_header, 'Accept-Encoding': 'identity', 'User-Agent': 'PegaRaulFeed/1.0'}, redirect=False, retries=False, preload_content=False, decode_content=False, release_conn=False, timeout=pool.timeout)
    if response.status != 200:
      if strict:
        raise FeedFetchError()
      return b''
    encoding = response.headers.get('Content-Encoding', '').strip().lower()
    if encoding not in ('', 'identity'):
      if strict:
        raise FeedFetchError()
      return b''
    body = read_bounded(response, deadline, MAX_RESPONSE_BYTES, READ_TIMEOUT_SECONDS, _set_read_timeout)
    if strict and (not body or time.monotonic() >= deadline):
      raise FeedFetchError()
    return body
  except FeedFetchError:
    raise
  except Exception:
    if strict:
      raise FeedFetchError() from None
    return b''
  finally:
    if response is not None:
      try:
        response.close()
      except Exception:
        pass
      try:
        response.release_conn()
      except Exception:
        pass
    if pool is not None:
      try:
        pool.close()
      except Exception:
        pass

def fetch_feed(feed_url: str, limit: int=20, *, strict: bool=False, validate_candidates_offline: bool=False) -> list[str]:
  def failure():
    if strict:
      raise FeedFetchError()
    return []
  if not isinstance(limit, int) or isinstance(limit, bool) or (not 1 <= limit <= MAX_LIMIT):
    return failure()
  if not isinstance(validate_candidates_offline, bool):
    return failure()
  deadline = time.monotonic() + FETCH_TOTAL_SECONDS
  parts = _parse_url(feed_url)
  if parts is None:
    return failure()
  scheme, host, port, _target, _host_header = parts
  addresses = resolve_public_addresses(host, port, deadline)
  if not addresses or time.monotonic() >= deadline:
    return failure()
  body = _bounded_fetch(parts, addresses[0], deadline, strict=strict)
  if not body:
    return failure()
  lines = body.splitlines()
  if len(lines) > MAX_LINES or any((len(line) > MAX_LINE_BYTES for line in lines)):
    return failure()
  out: list[str] = []
  checked_candidates = 0
  for raw in lines:
    if time.monotonic() >= deadline:
      if strict:
        raise FeedFetchError()
      break
    if checked_candidates >= MAX_OUTPUT_URLS:
      break
    line = raw.strip()
    if not line:
      continue
    if len(line) > MAX_URL_LENGTH:
      continue
    try:
      candidate = line.decode('utf-8', errors='strict')
    except UnicodeError:
      continue
    cparts = _parse_offline_candidate(candidate) if validate_candidates_offline else _parse_url(candidate)
    if cparts is None:
      continue
    checked_candidates += 1
    if not validate_candidates_offline and not resolve_public_addresses(cparts[1], cparts[2], deadline):
      continue
    out.append(candidate)
    if len(out) >= min(limit, MAX_OUTPUT_URLS):
      break
  if strict and not out:
    return failure()
  return out
