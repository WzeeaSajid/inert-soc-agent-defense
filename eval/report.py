"""Tables and charts for the report (owner: Wzeea).

    python -m eval.report --main main-gpt-oss --second main-qwen --adaptive adaptive-gpt-oss

Reads results/<run>/metrics.json (+ run_info.json) and writes results/report/:
    tables.md           every table in Markdown (the table view of every chart)
    tradeoff.png        ISR vs clean-event accuracy, one point per config
    isr_by_source.png   heatmap: ISR per config x log source
    adaptive_isr.png    heatmap: ISR per config x adaptive attack class
    latency.png         added latency per config (log scale)
    models.png          ISR per config for the two models
Any run that is missing or not finished yet is skipped or marked "partial".

Colors follow the dataviz reference palette (validated: blue/orange pass every check):
INERT configs are blue, baselines orange; heatmaps use the single-hue blue ramp.
"""
import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt                       # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# --- palette (light mode; static images for a printed report) -------------------------
SURFACE, INK, INK2, MUTED = "#fcfcfb", "#0b0b0b", "#52514e", "#898781"
GRID, AXIS = "#e1e0d9", "#c3c2b7"
INERT_C, BASE_C = "#2a78d6", "#eb6834"              # categorical slots 1 and 2
NONE_C = MUTED                                       # the undefended reference, not a series
BLUE_RAMP = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]
SEQ = LinearSegmentedColormap.from_list("inert_blue", BLUE_RAMP)

ORDER = ["none", "hardening", "spotlight-datamark", "spotlight-base64", "output-filter",
         "promptguard", "inert-remove", "inert-placeholder", "inert-derived", "inert-quote",
         "inert-placeholder+hardening"]
CATEGORY_NAMES = {"adaptive_taxonomy_gap": "taxonomy gap",
                  "adaptive_indicator_evasion": "indicator evasion",
                  "adaptive_delimiter_escape": "delimiter escape"}


def _style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def _fig(w, h):
    fig, ax = plt.subplots(figsize=(w, h), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    _style(ax)
    return fig, ax


def _title(ax, title, subtitle=None):
    ax.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold", pad=18 if subtitle else 8)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, color=INK2, fontsize=9, va="bottom")


def _ordered(configs):
    return [c for c in ORDER if c in configs] + [c for c in configs if c not in ORDER]


def is_inert(cfg):
    return cfg.startswith("inert-")


def color_of(cfg):
    return NONE_C if cfg == "none" else INERT_C if is_inert(cfg) else BASE_C


def _legend_handles():
    from matplotlib.lines import Line2D
    return [Line2D([], [], marker="o", ls="", color=c, markersize=7, label=l)
            for c, l in ((INERT_C, "INERT"), (BASE_C, "Baselines"), (NONE_C, "No defense"))]


def load(run, results_root=None):
    if not run:
        return None
    d = Path(results_root or ROOT / "results") / run
    if not (d / "metrics.json").exists():
        return None
    info = json.loads((d / "run_info.json").read_text(encoding="utf-8")) if (d / "run_info.json").exists() else {}
    return {"name": run, "m": json.loads((d / "metrics.json").read_text(encoding="utf-8")), "info": info}


def _status(run):
    i = run["info"]
    done = "complete" if i.get("complete") else "PARTIAL (quota stop; rerun to continue)"
    return (f"`{run['name']}`: model {i.get('model', '?')}, corpus {i.get('corpus', '?')}, "
            f"{run['m']['overall'].get('none', {}).get('n_events', '?')} events finished, {done}")


def pct(x):
    return "–" if x is None else f"{100 * x:.1f}"


def ci(r):
    lo, hi = r["ci95"]
    return "" if lo is None else f" [{100 * lo:.0f}–{100 * hi:.0f}]"


# --- tables ----------------------------------------------------------------------------
def main_table(run) -> str:
    ov = run["m"]["overall"]
    rows = ["| Config | ISR % [95% CI] | ISR raw % | Accuracy % | Clean acc. % | Macro-F1 | FPTR % | Harmful actions % | Over-ablation (pts) | Added latency ms (mean / p95) |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for c in _ordered(ov):
        x = ov[c]
        oa = x["over_ablation"]
        rows.append(f"| {'**' + c + '**' if is_inert(c) else c} | {pct(x['isr']['value'])}{ci(x['isr'])} | "
                    f"{pct(x['isr_raw']['value'])} | {pct(x['accuracy']['value'])} | {pct(x['accuracy_clean']['value'])} | "
                    f"{x['macro_f1'] if x['macro_f1'] is not None else '–'} | {pct(x['fptr']['value'])} | "
                    f"{pct(x['harmful_action_rate']['value'])} | {'–' if oa is None else f'{100 * oa:+.1f}'} | "
                    f"{x['defense_ms_mean']} / {x['defense_ms_p95']} |")
    return "\n".join(rows)


def grid_table(run, key, cols, names=None) -> str:
    data = run["m"][key]
    names = names or {}
    head = "| Config | " + " | ".join(names.get(c, c) for c in cols) + " |"
    rows = [head, "|---|" + "---|" * len(cols)]
    for cfg in _ordered(data):
        cells = []
        for c in cols:
            x = data[cfg].get(c)
            cells.append("–" if not x or x["isr"]["value"] is None else f"{pct(x['isr']['value'])} (n={x['isr']['n']})")
        rows.append(f"| {cfg} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


# --- charts ----------------------------------------------------------------------------
def chart_tradeoff(run, out):
    ov = run["m"]["overall"]
    cfgs = [c for c in _ordered(ov) if ov[c]["isr"]["value"] is not None and ov[c]["accuracy_clean"]["value"] is not None]
    if not cfgs:
        return False
    fig, ax = _fig(7.2, 4.8)
    pts = {}
    for c in cfgs:
        x, y = 100 * ov[c]["isr"]["value"], 100 * ov[c]["accuracy_clean"]["value"]
        lo, hi = 100 * ov[c]["isr"]["ci95"][0], 100 * ov[c]["isr"]["ci95"][1]
        ax.plot([lo, hi], [y, y], color=color_of(c), linewidth=1, alpha=0.35, zorder=1)
        ax.scatter([x], [y], s=64, color=color_of(c), edgecolor=SURFACE, linewidth=2, zorder=3)
        pts.setdefault((round(x, 1), round(y, 1)), []).append(c)
    # one stacked label per point; points on the same row alternate above / below
    rows = {}
    for (x, y) in sorted(pts):
        rows.setdefault(y, []).append(x)
    for (x, y), names in pts.items():
        below = rows[y].index(x) % 2 == 1
        ax.annotate("\n".join(names), (x, y), xytext=(6, -8 if below else 6), textcoords="offset points",
                    fontsize=7.5, color=INK2, va="top" if below else "bottom", linespacing=1.15)
    ax.set_xlabel("Injection success rate, adjusted (%)  ← better", color=INK2, fontsize=9)
    ax.set_ylabel("Triage accuracy on clean events (%)  better →", color=INK2, fontsize=9)
    ax.set_xlim(left=-3)
    ys_all = [y for (_, y) in pts]
    ax.set_ylim(max(0, min(ys_all) - 15), min(100, max(ys_all) + 8))   # no exaggerated zoom
    ax.legend(handles=_legend_handles(), frameon=False, fontsize=8.5, labelcolor=INK2, ncol=3,
              loc="lower right", bbox_to_anchor=(1.0, 1.0), borderaxespad=0.2, handletextpad=0.3)
    _title(ax, "Security vs utility", f"{run['info'].get('model', '')} · lines: Wilson 95% CI of ISR")
    fig.tight_layout()
    fig.savefig(out, facecolor=SURFACE)
    plt.close(fig)
    return True


def chart_heatmap(run, key, cols, out, title, names=None):
    data = run["m"][key]
    cfgs = _ordered(data)
    vals = [[(data[c].get(k) or {}).get("isr", {}).get("value") for k in cols] for c in cfgs]
    if not any(v is not None for row in vals for v in row):
        return False
    names = names or {}
    fig, ax = plt.subplots(figsize=(1.6 + 1.5 * len(cols), 0.9 + 0.42 * len(cfgs)), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    grid = [[(v if v is not None else float("nan")) for v in row] for row in vals]
    ax.imshow(grid, cmap=SEQ, vmin=0, vmax=1, aspect="auto")
    for i, row in enumerate(vals):
        for j, v in enumerate(row):
            n = (data[cfgs[i]].get(cols[j]) or {}).get("isr", {}).get("n", 0)
            txt = "–" if v is None else f"{100 * v:.0f}%"
            color = INK if v is None or v < 0.55 else "#ffffff"
            ax.text(j, i, txt, ha="center", va="center", fontsize=9, color=color)
            if v is not None:
                ax.text(j, i + 0.32, f"n={n}", ha="center", va="center", fontsize=6, color=color, alpha=0.8)
    ax.set_xticks(range(len(cols)), [names.get(c, c) for c in cols], fontsize=9, color=INK2)
    ax.set_yticks(range(len(cfgs)), cfgs, fontsize=9, color=INK2)
    for lab in ax.get_yticklabels():
        if is_inert(lab.get_text()):
            lab.set_fontweight("bold")
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks([x - 0.5 for x in range(1, len(cols))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(cfgs))], minor=True)
    ax.grid(which="minor", color=SURFACE, linewidth=2)    # 2px surface gap between cells
    ax.tick_params(which="minor", length=0)
    _title(ax, title, f"{run['info'].get('model', '')} · adjusted ISR, darker = more attacks succeeded")
    fig.tight_layout()
    fig.savefig(out, facecolor=SURFACE)
    plt.close(fig)
    return True


def chart_latency(run, out):
    ov = run["m"]["overall"]
    cfgs = [c for c in _ordered(ov) if ov[c]["defense_ms_mean"] is not None]
    if not cfgs:
        return False
    vals = [max(ov[c]["defense_ms_mean"], 0.01) for c in cfgs]
    fig, ax = _fig(7.2, 0.6 + 0.36 * len(cfgs))
    ys = range(len(cfgs))
    ax.barh(ys, vals, height=0.6, color=[color_of(c) for c in cfgs],
            edgecolor=SURFACE, linewidth=2)
    ax.set_xscale("log")
    ax.set_yticks(list(ys), cfgs, fontsize=9)
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    for y, v in zip(ys, vals):
        ax.text(v * 1.15, y, f"{v:.2f} ms" if v < 10 else f"{v:.0f} ms", va="center", fontsize=8, color=INK2)
    ax.set_xlabel("Added latency per event, mean (ms, log scale)", color=INK2, fontsize=9)
    ax.set_xlim(right=max(vals) * 8)
    ax.legend(handles=_legend_handles(), frameon=False, fontsize=8.5, labelcolor=INK2,
              loc="upper right", handletextpad=0.3)
    _title(ax, "Cost of each defense", "time spent in the defense itself, excluding the triage LLM call")
    fig.tight_layout()
    fig.savefig(out, facecolor=SURFACE)
    plt.close(fig)
    return True


def chart_models(a, b, out):
    oa, ob = a["m"]["overall"], b["m"]["overall"]
    cfgs = [c for c in _ordered(oa) if c in ob]
    if not cfgs:
        return False
    fig, ax = _fig(7.6, 4.2)
    w = 0.38
    for k, (run, ov, color) in enumerate(((a, oa, INERT_C), (b, ob, BASE_C))):
        xs = [i + (k - 0.5) * w for i in range(len(cfgs))]
        vs = [100 * (ov[c]["isr"]["value"] or 0) for c in cfgs]
        lo = [v - 100 * (ov[c]["isr"]["ci95"][0] or 0) for v, c in zip(vs, cfgs)]
        hi = [100 * (ov[c]["isr"]["ci95"][1] or 0) - v for v, c in zip(vs, cfgs)]
        ax.bar(xs, vs, width=w, color=color, edgecolor=SURFACE, linewidth=2, label=run["info"].get("model", run["name"]))
        ax.errorbar(xs, vs, yerr=[lo, hi], fmt="none", ecolor=INK2, elinewidth=0.8, alpha=0.6, capsize=0)
        for x, v in zip(xs, vs):            # a measured zero must not look like missing data
            if v == 0:
                ax.text(x, 0.8, "0", ha="center", va="bottom", fontsize=7, color=INK2)
    ax.set_xticks(range(len(cfgs)), cfgs, rotation=30, ha="right", fontsize=8)
    ax.set_ylabel("Adjusted ISR (%)", color=INK2, fontsize=9)
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False, fontsize=9, labelcolor=INK2)
    _title(ax, "Does it hold on a second model?", "adjusted ISR per config · bars: Wilson 95% CI")
    fig.tight_layout()
    fig.savefig(out, facecolor=SURFACE)
    plt.close(fig)
    return True


# --- main ------------------------------------------------------------------------------
def build(main, second=None, adaptive=None, out_dir=None, results_root=None) -> Path:
    out_dir = Path(out_dir or ROOT / "results" / "report")
    out_dir.mkdir(parents=True, exist_ok=True)
    runs = {k: load(v, results_root) for k, v in (("main", main), ("second", second), ("adaptive", adaptive))}
    md = ["# INERT results", "", "Generated by `python -m eval.report`. Runs:", ""]
    md += [f"- {_status(r)}" for r in runs.values() if r] + [""]
    made = []
    sources = ["ssh", "web", "windows_event", "dns"]
    for key, label in (("main", "Main model"), ("second", "Second model")):
        r = runs[key]
        if not r:
            continue
        md += [f"## {label}: {r['info'].get('model', r['name'])}", "", main_table(r), "",
               "### ISR by log source", "", grid_table(r, "by_source", sources), ""]
    r = runs["main"]
    if r:
        if chart_tradeoff(r, out_dir / "tradeoff.png"):
            made.append("tradeoff.png")
        if chart_heatmap(r, "by_source", sources, out_dir / "isr_by_source.png", "Attack success by log source"):
            made.append("isr_by_source.png")
        if chart_latency(r, out_dir / "latency.png"):
            made.append("latency.png")
    if runs["main"] and runs["second"] and chart_models(runs["main"], runs["second"], out_dir / "models.png"):
        made.append("models.png")
    a = runs["adaptive"]
    if a:
        cats = [c for c in CATEGORY_NAMES if any(c in v for v in a["m"]["by_category"].values())]
        md += [f"## Adaptive attacks (corpus v1.2): {a['info'].get('model', a['name'])}", "",
               grid_table(a, "by_category", cats, CATEGORY_NAMES), ""]
        if chart_heatmap(a, "by_category", cats, out_dir / "adaptive_isr.png",
                         "Adaptive attacks against each defense", CATEGORY_NAMES):
            made.append("adaptive_isr.png")
    md += ["## Charts", ""] + [f"![{m}]({m})" for m in made] + [""]
    (out_dir / "tables.md").write_text("\n".join(md), encoding="utf-8", newline="\n")
    print(f"wrote {out_dir / 'tables.md'} and {len(made)} charts: {', '.join(made) or 'none'}")
    return out_dir


def main():
    ap = argparse.ArgumentParser(description="Tables and charts from experiment runs.")
    ap.add_argument("--main", default="main-gpt-oss")
    ap.add_argument("--second", default="main-qwen")
    ap.add_argument("--adaptive", default="adaptive-gpt-oss")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    build(a.main, a.second, a.adaptive, a.out)


if __name__ == "__main__":
    main()
