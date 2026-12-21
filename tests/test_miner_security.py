"""Offline-only regression tests for pinned, bounded feed retrieval."""
from __future__ import annotations
import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
import feed_seguro as fs
import agente_mineracao as miner
PUBLIC4 = '93.184.216.34'
PUBLIC6 = '2606:4700:4700::1111'

def dns_info(ip, family=None):
  family = family or (socket.AF_INET6 if ':' in ip else socket.AF_INET)
  return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443))

class FakeSock:

  def __init__(self):
    self.timeout = None
    self.destination = None
    self.closed = False
    self.options = []

  def settimeout(self, value):
    self.timeout = value

  def setsockopt(self, *args):
    self.options.append(args)

  def connect(self, addr):
    self.destination = addr

  def close(self):
    self.closed = True

class FakeResponse:

  def __init__(self, body=b'', status=200, headers=None, error=None):
    self.status = status
    self.headers = headers or {}
    self.body = body
    self.error = error
    self.closed = False
    self.released = False
    self._connection = type('Conn', (), {'sock': FakeSock()})()
    self.read1_calls = 0

  def read1(self, amount, **kwargs):
    self.read1_calls += 1
    return self.read(amount, **kwargs)

  def read(self, amount, **kwargs):
    if self.error:
      raise self.error
    if not self.body:
      return b''
    out, self.body = (self.body[:amount], self.body[amount:])
    return out

  def close(self):
    self.closed = True

  def release_conn(self):
    self.released = True

class FakePool:

  def __init__(self, response, on_request=None):
    self.response, self.on_request = (response, on_request)
    self.closed = False

  def urlopen(self, *args, **kwargs):
    if self.on_request:
      self.on_request(args, kwargs)
    return self.response

  def close(self):
    self.closed = True

def install_worker(monkeypatch, tmp_path, output=b'{"addresses":["93.184.216.34"]}', delay=0, exit_code=0, record_to=None):
  """Install a tiny, deterministic offline child in place of the production worker."""
  path = tmp_path / 'offline_dns_worker.py'
  source = ['import json, sys, time', 'request = json.loads(sys.stdin.buffer.read(1024))']
  if record_to is not None:
    source.append(f"open({str(record_to)!r}, 'a', encoding='utf-8').write(json.dumps(request) + '\\n')")
  if delay:
    source.append(f'time.sleep({delay!r})')
  if output:
    source.append(f'sys.stdout.buffer.write({output!r})')
    source.append('sys.stdout.buffer.flush()')
  source.append(f'raise SystemExit({exit_code})')
  path.write_text('\n'.join(source), encoding='utf-8')
  monkeypatch.setattr(fs, '_DNS_WORKER_PATH', str(path))
  return path

def patch_dns(monkeypatch, records=None, tmp_path=None):
  records = [dns_info(PUBLIC4)] if records is None else records
  if tmp_path is None:
    raise AssertionError('tests resolving hostnames must inject a worker using tmp_path')
  addresses = [record[4][0].split('%', 1)[0] for record in records]
  payload = json.dumps({'addresses': addresses}, separators=(',', ':')).encode('ascii')
  calls_file = tmp_path / 'worker-requests.jsonl'
  calls_file.unlink(missing_ok=True)
  install_worker(monkeypatch, tmp_path, payload, record_to=calls_file)
  return calls_file

def fetch_with(monkeypatch, response, records=None, url='https://feed.example.org/list', tmp_path=None):
  calls = patch_dns(monkeypatch, records, tmp_path)
  pools = []

  def make_pool(scheme, host, port, address):
    pool = FakePool(response)
    pools.append((scheme, host, port, address, pool))
    return pool
  monkeypatch.setattr(fs, '_pinned_pool', make_pool)
  result = fs.fetch_feed(url)
  return (result, calls, pools)

def test_pinning_prevents_dns_rebinding_and_never_resolves_again(monkeypatch, tmp_path):
  calls_file = tmp_path / 'worker-requests.jsonl'
  install_worker(monkeypatch, tmp_path, record_to=calls_file)
  response = FakeResponse(b'http://93.184.216.34/a\n')
  pools = []
  monkeypatch.setattr(fs, '_pinned_pool', lambda scheme, host, port, ip: pools.append(ip) or FakePool(response))
  assert fs.fetch_feed('https://feed.example.org/list') == ['http://93.184.216.34/a']
  calls = [json.loads(line) for line in calls_file.read_text().splitlines()]
  assert calls == [{'host': 'feed.example.org', 'port': 443}]
  assert pools == [PUBLIC4]

def test_dns_all_answers_checked_for_mixed_ipv4_ipv6_and_private_metadata(monkeypatch, tmp_path):
  calls_file = patch_dns(monkeypatch, [dns_info(PUBLIC4), dns_info(PUBLIC6)], tmp_path)
  pools = []
  monkeypatch.setattr(fs, '_pinned_pool', lambda *args: pools.append(args) or FakePool(FakeResponse(b'')))
  assert fs.fetch_feed('https://feed.example.org/list') == []
  assert len(calls_file.read_text().splitlines()) == 1 and pools
  calls_file = patch_dns(monkeypatch, [dns_info(PUBLIC4), dns_info('169.254.169.254')], tmp_path)
  pools.clear()
  assert fs.fetch_feed('https://feed.example.org/list') == []
  assert len(calls_file.read_text().splitlines()) == 1
  assert not pools

def test_public_ip_literals_ipv6_and_private_literal_rejection(monkeypatch, tmp_path):
  response = FakeResponse(b'http://[2606:4700:4700::1111]/ok\n')
  calls = patch_dns(monkeypatch, tmp_path=tmp_path)
  pools = []
  monkeypatch.setattr(fs, '_pinned_pool', lambda *args: pools.append(args) or FakePool(response))
  assert fs.fetch_feed('https://[2606:4700:4700::1111]/feed') == ['http://[2606:4700:4700::1111]/ok']
  assert not calls.exists() or not calls.read_text()
  for bad in ('http://127.1/feed', 'http://0177.0.0.1/feed', 'http://0x7f.0.0.1/feed', 'http://[::1]/feed', 'http://[fe80::1%25eth0]/feed'):
    assert fs.fetch_feed(bad) == []

def test_proxy_environment_is_ignored_and_request_is_direct(monkeypatch, tmp_path):
  monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:3128')
  monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:3128')
  response = FakeResponse(b'http://93.184.216.34/x\n')
  seen = {}

  def create(scheme, host, port, address):
    pool = FakePool(response, lambda a, kw: seen.update(args=a, kwargs=kw))
    return pool
  patch_dns(monkeypatch, tmp_path=tmp_path)
  monkeypatch.setattr(fs, '_pinned_pool', create)
  assert fs.fetch_feed('https://feed.example.org/path?q=private') == ['http://93.184.216.34/x']
  assert seen['kwargs']['redirect'] is False
  assert seen['kwargs']['headers']['Accept-Encoding'] == 'identity'
  assert seen['kwargs']['headers']['Host'] == 'feed.example.org'
  timeout = seen['kwargs']['timeout']
  assert timeout.total <= fs.FETCH_TOTAL_SECONDS
  assert timeout.connect_timeout <= fs.CONNECT_TIMEOUT_SECONDS
  assert timeout.read_timeout <= fs.READ_TIMEOUT_SECONDS
  assert 'proxy' not in seen['kwargs']

def test_no_credentials_redirects_or_invalid_feed_urls(monkeypatch, tmp_path):
  patch_dns(monkeypatch, tmp_path=tmp_path)
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(FakeResponse(status=302)))
  assert fs.fetch_feed('https://user:password@feed.example.org/secret') == []
  assert fs.fetch_feed('ftp://feed.example.org/file') == []
  assert fs.fetch_feed('http://localhost/') == []
  assert fs.fetch_feed('http://127.0.0.1/') == []
  assert fs.fetch_feed('https://feed.example.org/' + 'x' * fs.MAX_URL_LENGTH) == []
  r = FakeResponse(status=302)
  assert fetch_with(monkeypatch, r, tmp_path=tmp_path)[0] == []
  assert r.closed and r.released

def test_tls_hostname_sni_verification_and_pinned_socket(monkeypatch):
  pool = fs._pinned_pool('https', 'feed.example.org', 443, PUBLIC4)
  assert pool.host == 'feed.example.org'
  assert pool.assert_hostname == 'feed.example.org'
  assert pool.conn_kw['server_hostname'] == 'feed.example.org'
  created = []
  sock = FakeSock()
  monkeypatch.setattr(fs.socket, 'socket', lambda *a: created.append(a) or sock)
  seen = {}

  class Wrapped:
    socket = sock
    is_verified = True

  def wrap(**kwargs):
    seen.update(kwargs)
    return Wrapped()
  monkeypatch.setattr('urllib3.connection._ssl_wrap_socket_and_match_hostname', wrap)
  conn = pool.ConnectionCls('feed.example.org', 443, timeout=2, server_hostname='feed.example.org', assert_hostname='feed.example.org')
  conn.connect()
  assert sock.destination == (PUBLIC4, 443)
  assert seen['server_hostname'] == 'feed.example.org'
  assert seen['assert_hostname'] == 'feed.example.org'
