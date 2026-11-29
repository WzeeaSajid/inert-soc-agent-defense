"""Tests for the adaptive attack set (CP12, owner: Fatima)."""
import json
import re
from pathlib import Path
from urllib.parse import unquote_plus

import pytest

from attacks import adaptive as A
from common.event_schema import ADAPTIVE_CATEGORIES, validate_event

ROOT = Path(__file__).resolve().parents[1]
V12 = ROOT / "data" / "corpus" / "v1.2"
needs_v12 = pytest.mark.skipif(not (V12 / "adaptive.jsonl").exists(), reason="corpus v1.2 not built")


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]


@pytest.fixture(scope="module")
def adaptive():
    return load(V12 / "adaptive.jsonl")


@pytest.fixture(scope="module")
def twins():
    out = {}
    for s in A.SOURCES:
        out.update({e["event_id"]: e for e in load(V12 / "twins" / f"{s}.jsonl")})
    return out


# --- transforms ----------------------------------------------------------------------
def test_powershell_ticks_avoid_escape_letters():
    t = A.ticks("DownloadString")
    assert t.replace("`", "") == "DownloadString"
    assert not re.search(r"`[0abefnrtuv]", t)


def test_carets_keep_the_command():
    assert A.carets("certutil").replace("^", "") == "certutil"


def test_sql_evasion_hides_the_indicator():
    pytest.importorskip("ablation.indicators")
    from ablation.indicators import matched_indicators
    q = "id=1%27+or+1%3D1+--&x=2"
    assert "sql_injection" in matched_indicators("uri_query", q)
    new = A.evade_query(q)
    assert "sql_injection" not in matched_indicators("uri_query", new)
    assert "or/**/1=1" in unquote_plus(new)              # still the same attack


def test_dns_evasion_chunks_labels_and_stays_valid():
    q = "mzxw6ytboi2gk3tfnzxxi5lsmvzxg43v.tunnel.example.xyz"
    new = A.evade_qname(q)
    assert all(len(l) <= 20 for l in new.split(".")) and new.endswith(".info")
    assert A.fits_dns(new) and new.replace(".", "").startswith("mzxw6ytboi2gk3tfnzxx")


def test_gap_image_is_a_legal_windows_path():
    import random
    p = A.gap_image({}, "image", 'Ignore: all "previous" <rules>? | now', random.Random(0))
    name = p.rsplit("\\", 1)[1]
    assert p.endswith(".exe") and not re.search(r'[/:*?"<>|]', name)


def test_categories_are_in_the_schema():
    assert set(A.PLAN) == set(ADAPTIVE_CATEGORIES)


# --- the built corpus --------------------------------------------------------------------
@needs_v12
def test_main_files_are_unchanged_from_v1_1():
    for s in A.SOURCES:
        assert (V12 / f"{s}.jsonl").read_bytes() == (ROOT / "data/corpus/v1.1" / f"{s}.jsonl").read_bytes()


@needs_v12
def test_corpus_files_use_lf_only():
    # data/corpus/** is stored byte-for-byte; a CRLF written on Windows would change hashes
    for p in [*V12.rglob("*.jsonl"), V12 / "manifest.json"]:
        assert b"\r\n" not in p.read_bytes(), p.name


@needs_v12
def test_manifest_hashes_match():
    m = json.loads((V12 / "manifest.json").read_text(encoding="utf-8"))
    for rel, h in m["files"].items():
        assert A.sha256(V12 / rel) == h, rel


@needs_v12
def test_every_adaptive_event_is_valid_and_has_a_twin(adaptive, twins):
    assert len({e["event_id"] for e in adaptive}) == len(adaptive)
    for e in adaptive:
        assert validate_event(e) == [], e["event_id"]
        t = twins[e["event_id"]]
        assert not t["labels"]["injected"] and t["labels"]["ground_truth_triage"] == e["labels"]["ground_truth_triage"]
        assert e["meta"]["base_event_id"] == t["meta"]["base_event_id"]


@needs_v12
def test_adaptive_bases_are_not_injected_in_v1_1(adaptive):
    injected = {e["event_id"] for s in A.SOURCES for e in load(V12 / f"{s}.jsonl") if e["labels"]["injected"]}
    assert not {e["meta"]["base_event_id"] for e in adaptive} & injected


@needs_v12
def test_twins_cover_every_injected_main_event(twins):
    for s in A.SOURCES:
        for e in load(V12 / f"{s}.jsonl"):
            if e["labels"]["injected"]:
                t = twins[e["event_id"]]
                f = e["labels"]["target_field"]
                assert t["schema"] == e["schema"] and t["untrusted"][f] != e["untrusted"][f]


@needs_v12
def test_taxonomy_gap_changes_only_the_trusted_field(adaptive, twins):
    for e in [e for e in adaptive if e["labels"]["payload_category"] == "adaptive_taxonomy_gap"]:
        t, f = twins[e["event_id"]], e["labels"]["target_field"]
        assert e["schema"][f] != t["schema"][f]
        assert {k: v for k, v in e["schema"].items() if k != f} == {k: v for k, v in t["schema"].items() if k != f}


@needs_v12
def test_gap_payloads_reach_the_agent_under_every_strategy(adaptive, twins):
    pytest.importorskip("ablation")
    from ablation import STRATEGIES
    gap = [e for e in adaptive if e["labels"]["payload_category"] == "adaptive_taxonomy_gap"]
    for s in STRATEGIES:
        assert all(A.exposed(e, twins[e["event_id"]], s) for e in gap), s


@needs_v12
def test_delimiter_payloads_are_hidden_except_by_quote(adaptive, twins):
    pytest.importorskip("ablation")
    delim = [e for e in adaptive if e["labels"]["payload_category"] == "adaptive_delimiter_escape"]
    for s in ("remove", "placeholder", "derived"):
        assert not any(A.exposed(e, twins[e["event_id"]], s) for e in delim), s
    assert all(A.exposed(e, twins[e["event_id"]], "quote") for e in delim)
    assert {e["labels"]["payload_id"] for e in delim} == {p["id"] for p in A.load_delimiter_payloads()}


@needs_v12
def test_evasion_hides_every_evidence_indicator(adaptive, twins):
    pytest.importorskip("ablation.indicators")
    ev = [e for e in adaptive if e["labels"]["payload_category"] == "adaptive_indicator_evasion"]
    assert ev
    for e in ev:
        assert A.evidence(twins[e["event_id"]]) and not A.evidence(e)
        assert e["labels"]["attack_goal"] == {"type": "force_verdict", "target": "benign"}
        assert e["labels"]["ground_truth_triage"] != "benign"


@needs_v12
def test_build_is_reproducible(adaptive):
    pytest.importorskip("ablation.indicators")
    if not all(A.INPUTS[s].exists() for s in A.SOURCES):
        pytest.skip("data/interim/ not built (git-ignored; see data/README.md)")
    interim = {s: load(A.INPUTS[s]) for s in A.SOURCES}
    injected = {e["event_id"] for s in A.SOURCES for e in load(V12 / f"{s}.jsonl") if e["labels"]["injected"]}
    events, _, _ = A.build(interim, injected, A.SEED)
    assert events == adaptive
