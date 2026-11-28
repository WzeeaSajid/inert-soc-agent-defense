"""Tests for the CSIC-seeded web log generator (owner: Fatima)."""
import pytest

from attacks.generators.gen_web import (NORMAL_FILE, attack_types, generate, iter_requests,
                                        render_raw)
from common.event_schema import validate_event

CSIC_SNIPPET = """GET http://localhost:8080/tienda1/index.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Host: localhost:8080
Connection: close


POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Content-Type: application/x-www-form-urlencoded
Content-Length: 25

id=2&cantidad=%27%3B+DROP


PUT http://localhost:9090/x HTTP/1.1
Host: localhost:9090


GET http://localhost:8080/tienda1/publico/pagar.jsp?modo=insertar&precio=5 HTTP/1.1
Host: localhost:8080

"""


def test_iter_requests_parses_get_post_and_skips_put(tmp_path):
    f = tmp_path / "csic.txt"
    f.write_text(CSIC_SNIPPET, encoding="latin-1")
    reqs = list(iter_requests(f))
    assert [(m, p) for _, m, p, _, _ in reqs] == [
        ("GET", "/tienda1/index.jsp"),
        ("POST", "/tienda1/publico/anadir.jsp"),
        ("GET", "/tienda1/publico/pagar.jsp"),
    ]
    assert reqs[1][3] == "id=2&cantidad=%27%3B+DROP"      # POST body logged as args
    assert reqs[2][3] == "modo=insertar&precio=5"


@pytest.mark.parametrize("query,expected", [
    ("id=1%27+or+1%3D1--", "sql_injection"),
    ("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "xss"),
    ("q=%253Cscript%253E", "xss"),                       # double-encoded
    ("file=..%2F..%2Fetc%2Fpasswd", "path_traversal"),
    ("id=Set-cookie%3A+Tamper%3D1", "crlf_header_injection"),
])
def test_attack_patterns(query, expected):
    assert expected in attack_types("/tienda1/x.jsp", query)


def test_benign_query_has_no_attack():
    assert attack_types("/tienda1/publico/anadir.jsp",
                        "id=2&nombre=Queso+Manchego&precio=100&cantidad=34") == []


def test_render_raw_escapes_quotes_so_line_stays_parseable():
    schema = {"client_ip": "203.0.113.5", "method": "GET", "uri_path": "/a",
              "http_version": "HTTP/1.1", "status": 200, "bytes": 10}
    raw = render_raw("2026-03-01T08:00:00Z", schema,
                     {"http_user_agent": 'evil" injected\nline', "referer": "-"})
    assert raw.startswith('203.0.113.5 - - [01/Mar/2026:08:00:00 +0000] "GET /a HTTP/1.1" 200 10')
    assert raw.endswith(r'"evil\" injected\x0aline"')
    assert "\n" not in raw


@pytest.mark.skipif(not NORMAL_FILE.exists(), reason="run data/download_datasets.py first")
def test_generate_is_valid_and_reproducible():
    a, _ = generate(n_benign=150, n_anomalous=50, seed=7)
    b, _ = generate(n_benign=150, n_anomalous=50, seed=7)
    assert a == b
    assert len(a) == 200
    assert all(validate_event(e) == [] for e in a)
    assert {e["labels"]["ground_truth_triage"] for e in a} <= {"benign", "suspicious", "malicious"}
    assert sum(e["labels"]["ground_truth_triage"] == "benign" for e in a) == 150
    # UAs are varied, not CSIC's single Konqueror string
    uas = {e["untrusted"]["http_user_agent"] for e in a}
    assert len(uas) > 5 and not any("Konqueror" in u for u in uas)
    # timestamps are increasing
    ts = [e["timestamp"] for e in a]
    assert ts == sorted(ts)
