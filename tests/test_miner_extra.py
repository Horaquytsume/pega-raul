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

def test_reject_compression_oversized_truncated_and_deadline(monkeypatch, tmp_path):
  for headers, body, error in [({'Content-Encoding': 'gzip'}, b'x', None), ({'Content-Length': str(fs.MAX_RESPONSE_BYTES + 1)}, b'x', None), ({}, b'', OSError('SECRET truncated body'))]:
    response = FakeResponse(body, headers=headers, error=error)
    result, _, _ = fetch_with(monkeypatch, response, tmp_path=tmp_path)
    assert result == []
    assert response.closed and response.released
  parts = fs._parse_url('https://feed.example.org/x')
  response = FakeResponse(b'x' * (fs.MAX_RESPONSE_BYTES + 1))
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(response))
  assert fs._bounded_fetch(parts, PUBLIC4, time.monotonic() + 10) == b''
  assert response.closed and response.released
  response = FakeResponse(b'ok')
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(response))
  parts = fs._parse_url('https://feed.example.org/x')
  assert fs._bounded_fetch(parts, PUBLIC4, time.monotonic() - 1) == b''

def test_explicit_zero_port_is_rejected():
  assert fs._parse_url('http://feed.example.org:0/list') is None
  assert fs._parse_url('https://feed.example.org:0/list') is None

def test_read1_and_detached_connection_socket_fallback(monkeypatch):
  response = FakeResponse(b'close-delimited body')
  sock = FakeSock()
  response._connection.sock = None
  response._fp = type('FP', (), {'fp': type('Buffered', (), {'raw': type('Raw', (), {'_sock': sock})()})()})()
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(response))
  parts = fs._parse_url('http://feed.example.org/list')
  result = fs._bounded_fetch(parts, PUBLIC4, time.monotonic() + 2)
  assert result == b'close-delimited body'
  assert response.read1_calls >= 1
  assert sock.timeout is not None
  assert response.closed and response.released

def test_candidate_url_validation_and_output_resource_bounds(monkeypatch, tmp_path):
  body = 'http://127.0.0.1/a\nhttp://169.254.169.254/latest\nhttp://user:pw@93.184.216.34/a\nftp://93.184.216.34/a\nhttp://0177.0.0.1/a\nhttp://93.184.216.34/good\n'.encode()
  response = FakeResponse(body)
  patch_dns(monkeypatch, tmp_path=tmp_path)
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(response))
  assert fs.fetch_feed('https://feed.example.org/list') == ['http://93.184.216.34/good']
  assert fs.fetch_feed('https://feed.example.org/list', 0) == []
  assert fs.fetch_feed('https://feed.example.org/list', fs.MAX_LIMIT + 1) == []
  assert fs.fetch_feed('https://feed.example.org/list', True) == []
  too_many = FakeResponse(b'\n'.join([b'http://93.184.216.34/x'] * (fs.MAX_LINES + 1)))
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(too_many))
  assert fs.fetch_feed('https://feed.example.org/list') == []
  too_long = FakeResponse(b'x' * (fs.MAX_LINE_BYTES + 1))
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(too_long))
  assert fs.fetch_feed('https://feed.example.org/list') == []
  many_urls = FakeResponse(b'\n'.join([b'http://93.184.216.34/x'] * (fs.MAX_OUTPUT_URLS + 5)))
  monkeypatch.setattr(fs, '_pinned_pool', lambda *a: FakePool(many_urls))
  assert len(fs.fetch_feed('https://feed.example.org/list', fs.MAX_LIMIT)) == fs.MAX_OUTPUT_URLS

def test_cli_bounds_feed_count_and_sanitized_failure_logs(monkeypatch, capsys):
  with pytest.raises(miner.MinerRunError):
    miner.executar_rodada(0)
  monkeypatch.setenv('MINER_FEEDS', ','.join(['https://a.example/x'] * (fs.MAX_FEEDS + 1)))
  with pytest.raises(miner.MinerRunError):
    miner.executar_rodada(1)
  for args in (('--interval', '1'), ('--interval', '999999'), ('--limit', '0'), ('--limit', '101')):
    monkeypatch.setattr(sys, 'argv', ['miner', *args])
    with pytest.raises(SystemExit):
      miner.main()
  secret = 'https://feed.example.org/?token=highly-secret'
  monkeypatch.setattr(miner, 'fetch_feed', lambda *a, **k: (_ for _ in ()).throw(RuntimeError(secret)))
  assert miner.coletar_urls_feed(secret) == []
  assert 'highly-secret' not in capsys.readouterr().out
