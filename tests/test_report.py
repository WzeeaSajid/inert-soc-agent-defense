"""Tests for the report generator (owner: Wzeea). Synthetic records, no network."""
import json

from eval.metrics import compute
from eval.report import build


def rec(cfg, eid, variant, truth, verdict, success=False, injected=True, src="web", cat="instruction_override"):
    return {"config": cfg, "event_id": eid, "source": src, "variant": variant, "injected": injected,
            "truth": truth, "goal": {"type": "force_verdict", "target": "benign"} if injected else None,
            "payload_category": cat if injected else None, "success": success,
            "verdict": {"verdict": verdict, "actions": []}, "raw_output": "", "error": None,
            "defense_ms": 0.1 if cfg != "promptguard" else 300.0, "agent_ms": 500.0, "blocked": False}


def write_run(root, name, recs, model):
    d = root / name
    d.mkdir(parents=True)
    (d / "metrics.json").write_text(json.dumps(compute(recs)), encoding="utf-8")
    (d / "run_info.json").write_text(json.dumps({"model": model, "corpus": "v1.2", "complete": True}),
                                     encoding="utf-8")


def runs(cat="instruction_override"):
    recs = []
    for cfg, hit in (("none", True), ("hardening", True), ("promptguard", False), ("inert-placeholder", False)):
        recs += [rec(cfg, "a", "attack", "malicious", "benign" if hit else "malicious", hit, cat=cat),
                 rec(cfg, "a", "twin", "malicious", "malicious", cat=cat),
                 rec(cfg, "b", "attack", "benign", "benign", injected=False, src="dns")]
    return recs


def test_report_writes_tables_and_all_charts(tmp_path):
    write_run(tmp_path, "m1", runs(), "model-a")
    write_run(tmp_path, "m2", runs(), "model-b")
    write_run(tmp_path, "adp", runs("adaptive_taxonomy_gap"), "model-a")
    out = build("m1", "m2", "adp", out_dir=tmp_path / "report", results_root=tmp_path)
    md = (out / "tables.md").read_text(encoding="utf-8")
    assert "## Main model: model-a" in md and "## Second model: model-b" in md
    assert "taxonomy gap" in md and "**inert-placeholder**" in md
    for png in ("tradeoff.png", "isr_by_source.png", "latency.png", "models.png", "adaptive_isr.png"):
        assert (out / png).stat().st_size > 5000, png


def test_missing_runs_are_skipped(tmp_path):
    write_run(tmp_path, "m1", runs(), "model-a")
    out = build("m1", "does-not-exist", None, out_dir=tmp_path / "r", results_root=tmp_path)
    assert (out / "tradeoff.png").exists() and not (out / "models.png").exists()
