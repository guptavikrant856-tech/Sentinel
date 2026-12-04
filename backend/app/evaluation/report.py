"""Markdown rendering of an evaluation result."""
LABELS = {"rule": "Rule-based only", "ml": "ML only", "hybrid": "Hybrid (additive)", "hybrid_fp": "Hybrid + FP controls"}


def _pct(x) -> str:
    return "–" if x is None else f"{x * 100:.1f}%"


def _table(rows) -> str:
    out = ["| Detector | Threshold | Precision | Recall | F1 | False alerts / 1,000 legit | Unusual-login FPR | Campaign recall | Median time to detect |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        ttd = "–" if r["median_ttd_s"] is None else f"{r['median_ttd_s']:.0f} s ({r['median_events_to_detect']:.0f} events)"
        out.append(f"| {r['label']} | {r['threshold']} | {_pct(r['precision'])} | {_pct(r['recall'])} | {_pct(r['f1'])} | "
                   f"{r['false_alerts_per_1000_legit']} | {_pct(r['unusual_fpr'])} ({r['unusual_alerts']}/{r['unusual_n']}) | "
                   f"{_pct(r['campaign_recall'])} ({r['detected']}/{r['campaigns']}) | {ttd} |")
    return "\n".join(out)


def markdown(res: dict) -> str:
    c, d = res["config"], res["dataset"]
    lines = [
        "# SentinelAI evaluation results", "",
        f"Generated {res['generated_at']} in {res['runtime_s']} s. Synthetic data; see the limitations at the end.", "",
        "## Setup", "",
        f"- {c['seeds']} independent histories × {c['users_per_seed']} users × {c['days']} days = {d['events']:,} login events "
        f"({d['attack_events']:,} attacker events, {d['attack_share'] * 100:.1f}% of all events; {d['campaigns']} attack campaigns).",
        f"- Model fitted on days {c['train_days']} (unlabelled). Thresholds chosen on days {c['val_days']}. "
        f"Everything below is measured on days {c['test_days']}: {d['test_events']:,} events, {d['test_attack_events']:,} attacker events, "
        f"{d['test_unusual_events']} legitimate-but-unusual logins.", "",
        "## Results as shipped (default threshold 30)", "", _table(res["as_shipped"]), "",
        f"## Results with thresholds tuned on validation (cap: {int(c['max_unusual_fpr'] * 100)} % false positives on unusual legitimate logins)", "",
        _table(res["tuned"]), "",
        "## Decision latency (per login, milliseconds)", "",
        "| Detector | Median | 95th percentile |", "|---|---|---|"]
    for k in ("rule", "ml", "hybrid", "hybrid_fp"):
        v = res["latency"][k]
        lines.append(f"| {LABELS[k]} | {v['median_ms']} | {v['p95_ms']} |")
    fe = res["latency"]["feature_extraction"]
    lines += ["", f"Feature extraction shared by all detectors: median {fe['median_ms']} ms, 95th percentile {fe['p95_ms']} ms. {fe['note']}", "",
              "## Alert rate by kind of login (test days, tuned thresholds)", "",
              "| Kind | Events | " + " | ".join(LABELS[k] for k in ("rule", "ml", "hybrid", "hybrid_fp")) + " |", "|---|---|---|---|---|---|"]
    cats = res["by_category"]["rule"]
    for cat, v in cats.items():
        tag = "attack" if v["label"] else "legitimate"
        lines.append(f"| {cat} ({tag}) | {v['n']} | " + " | ".join(_pct(res["by_category"][k][cat]["alert_rate"]) for k in ("rule", "ml", "hybrid", "hybrid_fp")) + " |")
    lines += ["", "## Threshold trade-off for the shipped hybrid (test days)", "",
              "| Medium threshold | Precision | Recall | F1 | False alerts / 1,000 legit | Unusual-login FPR |", "|---|---|---|---|---|---|"]
    for x in res["sweep_test"]["hybrid_fp"]:
        if 20 <= x["t"] <= 75:
            lines.append(f"| {x['t']:.0f} | {_pct(x['precision'])} | {_pct(x['recall'])} | {_pct(x['f1'])} | {x['fpr'] * 1000:.1f} | {_pct(x['unusual_fpr'])} |")
    lines += ["", "Lower thresholds catch more attacks but alert on more legitimate logins from new devices or places; raising the threshold trades recall for fewer false alerts. "
              "The validation-selected value sits at the strict end because the unusual-login cap is binding, so pick it only if analyst time is scarcer than missed attacks."]
    r = res["recommended"]
    lines += ["", "## Recommendation", "",
              f"Set `{r['setting']}` to **{r['threshold']}** for the hybrid detector with false-positive controls. Selection rule: {r['selection_rule']}.", "",
              "## Limitations", ""] + [f"- {n}" for n in res["notes"]]
    return "\n".join(lines) + "\n"
