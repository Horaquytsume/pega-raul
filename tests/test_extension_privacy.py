import json
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
BACKGROUND = ROOT / "extensao" / "background.js"


def _evaluate_policy(urls):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js não está disponível para testar a política JavaScript")
    script = r"""
const fs = require('fs');
const vm = require('vm');
const source = fs.readFileSync(process.argv[1], 'utf8');
const context = { URL, chrome: { tabs: { onUpdated: { addListener() {} } } }, console };
vm.createContext(context);
vm.runInContext(source, context);
const urls = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(urls.map(url => context.getAnalysisUrl(url))));
"""
    result = subprocess.run(
        [node, "-e", script, str(BACKGROUND)],
        input=json.dumps(urls), text=True, capture_output=True, check=True,
    )
    return json.loads(result.stdout)


def test_analysis_sends_only_origin_not_url_secrets():
    urls = [
        "https://shop.example/path/order-123?access_token=secret#private",
        "https://example.test/reset/secret-token?email=user@example.test",
        "https://user:password@example.test/private",
        "javascript:alert(1)",
        "not a URL",
    ]
    assert _evaluate_policy(urls) == [
        "https://shop.example",
        "https://example.test",
        None,
        None,
        None,
    ]


def test_analysis_preserves_supported_origin_and_port():
    assert _evaluate_policy(["http://localhost:8000/a?token=x", "https://site.example/"]) == [
        "http://localhost:8000",
        "https://site.example",
    ]
