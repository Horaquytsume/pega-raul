"""Offline URL scoring regressions: indicators are clues, never verdicts."""
from __future__ import annotations

import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from analisador_url import analisar_url, normalizar_url  # noqa: E402


def inspect(url: str):
    return analisar_url(url, salvar_db=False)


def test_https_is_not_a_legitimacy_signal_and_http_is_only_a_clue():
    secure = inspect("https://example.com")
    insecure = inspect("http://example.com")

    assert secure["score"] == 0
    assert any("HTTPS não confirma" in item for item in secure["indicadores"])
    assert insecure["score"] == 15
    assert "Conexão sem HTTPS" in insecure["indicadores"]
    assert secure["nivel_risco"] == "BAIXO"


def test_normalization_preserves_explicit_scheme_and_only_trims_edges():
    assert normalizar_url("  example.com/caminho  ") == "http://example.com/caminho"
    assert normalizar_url(" https://example.com/a?b=c ") == "https://example.com/a?b=c"
    assert normalizar_url("ftp://example.com/file") == "ftp://example.com/file"


def test_credentials_in_authority_are_flagged_but_at_sign_in_query_is_not():
    deceptive = inspect("https://brand.example@attacker.example/login")
    harmless_query = inspect("https://example.com/?contact=a@b.example")

    assert any("Credenciais" in item for item in deceptive["indicadores"])
    assert deceptive["host"] == "attacker.example"
    assert not any("Credenciais" in item for item in harmless_query["indicadores"])
    assert harmless_query["score"] == 0


def test_ip_literals_are_checked_with_ipaddress_and_malformed_host_is_safe():
    ipv4 = inspect("https://192.0.2.8/path")
    ipv6 = inspect("https://[2001:db8::1]/")
    malformed = inspect("https://bad_host.example/")
    invalid_ip_text = inspect("https://999.999.999.999/")

    assert "URL aponta diretamente para endereço IP" in ipv4["indicadores"]
    assert "URL aponta diretamente para endereço IP" in ipv6["indicadores"]
    assert any("Formato incomum" in item for item in malformed["indicadores"])
    assert any("Formato incomum" in item for item in invalid_ip_text["indicadores"])


def test_only_one_terminal_dns_root_dot_is_normalized():
    valid_fqdn = inspect("https://example.com./")
    malformed = inspect("https://example.com../")

    assert valid_fqdn["host"] == "example.com"
    assert not any("Formato incomum" in item for item in valid_fqdn["indicadores"])
    assert malformed["host"] == "example.com."
    assert any("Formato incomum" in item for item in malformed["indicadores"])


def test_idn_is_reported_without_treating_international_text_as_fraud():
    result = inspect("https://пример.рф/")
    assert result["score"] == 0
    assert result["host"] == "пример.рф"
    assert any("caracteres internacionais" in item for item in result["indicadores"])


def test_keyword_matching_uses_token_boundaries_not_arbitrary_substrings():
    ordinary = inspect("https://pixel.example/path")
    suspicious = inspect("https://example.com/pix/resgate")

    assert not any("Termos que também" in item for item in ordinary["indicadores"])
    assert any("Termos que também" in item for item in suspicious["indicadores"])


def test_malformed_ports_and_unusual_schemes_do_not_crash():
    malformed_port = inspect("https://example.com:abc/")
    unsupported = inspect("ftp://example.com/file")

    assert any("Porta da URL malformada" in item for item in malformed_port["indicadores"])
    assert any("Esquema de URL" in item for item in unsupported["indicadores"])
    assert unsupported["host"] == "example.com"


def test_resolver_dns_flag_is_accepted_but_analyzer_never_looks_up_hosts(monkeypatch):
    def forbidden_lookup(*args, **kwargs):
        raise AssertionError("URL analyzer must remain offline")

    monkeypatch.setattr(socket, "gethostbyname", forbidden_lookup)
    result = analisar_url("https://example.com", salvar_db=False, resolver_dns=True)
    assert result["host"] == "example.com"
    assert "score" in result and "indicadores" in result


def test_legacy_result_fields_remain_available():
    result = inspect("https://example.com")
    assert set(("origem", "alvo", "host", "score", "nivel_risco", "indicadores", "resumo")) <= set(result)
    assert result["origem"] == "url"
