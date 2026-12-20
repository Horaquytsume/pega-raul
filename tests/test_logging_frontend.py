"""Offline regression tests for safe logs, feed boundaries, and DOM-only rendering."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import agente_alertas  # noqa: E402
import agente_mineracao  # noqa: E402
from log_sanitizer import redact_log_text  # noqa: E402


class SafeLoggingTests(unittest.TestCase):
    def test_redacts_common_sensitive_values(self):
        text = (
            "CPF 123.456.789-01 CNPJ 12.345.678/0001-99 email a@b.example "
            "pix: chave-secreta https://host.example/path?token=abc "
            "Bearer abcd.secret and 123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        )
        safe = redact_log_text(text)
        for secret in (
            "123.456.789-01", "12.345.678/0001-99", "a@b.example",
            "chave-secreta", "?token=abc", "abcd.secret",
            "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        ):
            self.assertNotIn(secret, safe)
        self.assertIn("[URL omitida]", safe)

    def test_exception_objects_are_not_rendered(self):
        self.assertNotIn("private server detail", redact_log_text(RuntimeError("private server detail")))

    def test_alert_dry_run_does_not_print_payload(self):
        record = {
            "id": 7, "origem": "url", "alvo": "CPF 123.456.789-01",
            "score": 99, "nivel_risco": "CRITICO", "indicadores": '["pix: segredo"]',
            "criado_em": "2026-01-01",
        }
        with patch("builtins.print") as output:
            agente_alertas.despachar_alertas(record, dry_run=True)
        printed = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertNotIn("123.456.789-01", printed)
        self.assertNotIn("segredo", printed)

    def test_agent_main_suppresses_unexpected_exception_details(self):
        with patch.object(sys, "argv", ["agente_alertas.py", "--once"]), \
             patch.object(agente_alertas, "verificar_e_alertar", side_effect=RuntimeError("CPF 123.456.789-01 secret server trace")), \
             patch("builtins.print") as output:
            agente_alertas.main()
        printed = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertNotIn("123.456.789-01", printed)
        self.assertNotIn("secret server trace", printed)
        self.assertIn("detalhes omitidos", printed)

    def test_miner_main_runs_once_with_redacted_logging(self):
        with patch.object(sys, "argv", ["agente_mineracao.py", "--once"]), \
             patch.object(agente_mineracao, "executar_rodada", return_value=2), \
             patch("builtins.print") as output:
            agente_mineracao.main()
        printed = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Agente de mineração ativo", printed)
        self.assertIn("2 nova(s) URL(s)", printed)
        self.assertNotIn("detalhes omitidos", printed)

    def test_miner_request_error_is_not_printed(self):
        secret = "https://feed.example/?token=secret-value"
        with patch.object(agente_mineracao, "feed_url_publico", return_value=True), \
             patch.object(agente_mineracao.requests, "get", side_effect=agente_mineracao.requests.RequestException(secret)), \
             patch("builtins.print") as output:
            self.assertEqual(agente_mineracao.coletar_urls_feed(secret), [])
        printed = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertNotIn("secret-value", printed)
        self.assertNotIn(secret, printed)


class FeedBoundaryTests(unittest.TestCase):
    def test_rejects_private_dns_answer(self):
        info = (None, None, None, None, ("127.0.0.1", 80))
        with patch.object(agente_mineracao.socket, "getaddrinfo", return_value=[info]):
            self.assertFalse(agente_mineracao.feed_url_publico("https://feed.example/list"))

    def test_rejects_credentials_and_non_http_schemes(self):
        self.assertFalse(agente_mineracao.feed_url_publico("https://user:pass@feed.example/list"))
        self.assertFalse(agente_mineracao.feed_url_publico("file:///etc/passwd"))

    def test_request_does_not_follow_redirects(self):
        public_info = (None, None, None, None, ("93.184.216.34", 443))
        response = type("Response", (), {"status_code": 302, "text": ""})()
        with patch.object(agente_mineracao.socket, "getaddrinfo", return_value=[public_info]), \
             patch.object(agente_mineracao.requests, "get", return_value=response) as get:
            self.assertEqual(agente_mineracao.coletar_urls_feed("https://feed.example/list"), [])
        self.assertIs(get.call_args.kwargs["allow_redirects"], False)


class FrontendRenderingTests(unittest.TestCase):
    def test_untrusted_ranking_values_are_not_inserted_as_html(self):
        source = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", source)
        self.assertIn("cell.textContent = String(valor)", source)
        self.assertIn("pill.textContent = nivelInformado", source)
        self.assertIn("niveisPermitidos", source)


if __name__ == "__main__":
    unittest.main()
