"""Offline checks that listed candidates need no DNS in opt-in mode."""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
import feed_seguro as fs

FEED_HOST = 'feed.example.org'
PUBLIC_ADDRESS = '93.184.216.34'


def install_feed(monkeypatch, body: bytes, resolved_hosts: list[str] | None = None):
  """Stub feed transport and DNS; no socket or network access is used."""
  calls = []
  allowed_hosts = set(resolved_hosts or [FEED_HOST])

  def resolve(host, port, deadline=None):
    calls.append((host, port))
    return [PUBLIC_ADDRESS] if host in allowed_hosts else []

  monkeypatch.setattr(fs, 'resolve_public_addresses', resolve)
  monkeypatch.setattr(fs, '_bounded_fetch', lambda parts, address, deadline, strict=False: body)
  return calls


def test_offline_mode_resolves_feed_host_but_never_candidate_hostname(monkeypatch):
  candidate = 'https://candidate.example.net/path'
  calls = install_feed(monkeypatch, (candidate + '\n').encode())

  result = fs.fetch_feed(
      'https://feed.example.org/list', validate_candidates_offline=True)

  assert result == [candidate]
  assert calls == [(FEED_HOST, 443)]


def test_offline_mode_rejects_private_ip_literal_without_resolving_it(monkeypatch):
  calls = install_feed(monkeypatch, b'http://192.168.1.20/private\n')

  result = fs.fetch_feed(
      'https://feed.example.org/list', validate_candidates_offline=True)

  assert result == []
  assert calls == [(FEED_HOST, 443)]


def test_offline_mode_rejects_reserved_candidate_domains_without_dns(monkeypatch):
  for domain in ('node.example', 'node.local', 'node.arpa'):
    calls = install_feed(monkeypatch, f'https://{domain}/path\n'.encode())

    result = fs.fetch_feed(
        'https://feed.example.org/list', validate_candidates_offline=True)

    assert result == []
    assert calls == [(FEED_HOST, 443)]


def test_default_fetch_still_resolves_candidate_and_generic_parser_is_unchanged(monkeypatch):
  candidate = 'https://candidate.example.net/path'
  calls = install_feed(monkeypatch, (candidate + '\n').encode(),
                       resolved_hosts=[FEED_HOST, 'candidate.example.net'])

  result = fs.fetch_feed('https://feed.example.org/list')

  assert result == [candidate]
  assert calls == [(FEED_HOST, 443), ('candidate.example.net', 443)]
  assert fs._parse_url(candidate) is not None
  assert fs._parse_url('http://192.168.1.20/path') is None
