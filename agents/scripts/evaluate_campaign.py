"""Offline multi-scenario evaluation of a capture campaign (never calls Loki, Prometheus, a network or an LLM).

    python -I -B scripts/evaluate_campaign.py --campaign eval-data/campaigns/multi-incident-2026-10 \
                                              --labels <campaign>/labels/window_labels.json [--out-root DIR]

Builds on ``evaluate_log_signatures.py`` (imported read-only: same window verification, same signatures
``log-signatures-1``, same quality categories) and adds the comparisons a multi-incident campaign needs.
Every rule below is fixed before the campaign data exist (CAMPAIGN_RULES); none is tuned on the results.

  * rising set R(w): signatures classed NEW/UP at level ERROR/WARNING/CRITICAL (the evaluator's "alarm");
  * detection by logs: R(w) non-empty; localisation: R(w) holds a signature emitted by the scenario's target;
  * catalogue-expected log events (from the simulator catalogue, application services only) rising or not;
  * scenario profile: signatures rising in >= half of that scenario's usable windows;
  * discriminating signature for S: in profile(S), rising in no window of another scenario nor in any control;
  * leave-one-out nearest-profile classification (Jaccard of R(w) with the other windows' profiles;
    empty R(w) -> "none"; no overlap or a tie -> "unknown"), reported as a confusion matrix of counts, once on
    all rising ERROR/WARNING signatures and once on resource-role signatures only (propagation symptoms out);
  * chronology: injection, first rising signature, first rising resource / symptom signature, first firing
    alert (evaluator metadata recorded during the campaign).

Labels (scenario names, run ids) come from an evaluator-only file and never reach the signatures themselves.
Rates are counts with exact binomial intervals; there is no aggregated score.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

sys.dont_write_bytecode = True

CAMPAIGN_EVAL_VERSION = "campaign-eval-1"
EVALUATOR = Path(__file__).resolve().with_name("evaluate_log_signatures.py")
AGENTS_DIR = Path(__file__).resolve().parents[1]

CAMPAIGN_RULES = {
    "alarm_levels": ["ERROR", "WARNING", "CRITICAL"],
    "rising_classes": ["NEW", "UP"],
    "usable_categories": ["injected_clean", "injected_confounded", "control_clean", "control_confounded",
                          "control_spontaneous_anomaly"],
    "profile_min_share": 0.5,
    "targets": {"db_pool_exhaustion": ["order-service"], "db_slow_queries": ["inventory-service"],
                "payment_provider_outage": ["payment-service"], "inventory_latency": ["inventory-service"],
                "network_latency": ["order-service"], "cpu_saturation": ["order-service"]},
    # simulator catalogue, expected_symptoms with signal=log, application services only
    "catalogue_expected_log_events": {
        "db_pool_exhaustion": [["order-service", "db_pool_acquire_timeout"], ["api-gateway", "dependency_failed"]],
        "db_slow_queries": [],                         # only the PostgreSQL slow-query log (infrastructure)
        "payment_provider_outage": [["payment-service", "payment_provider_timeout"], ["payment-service", "payment_failed"]],
        "inventory_latency": [["order-service", "upstream_timeout"], ["order-service", "checkout_rejected"]],
        "network_latency": [["order-service", "upstream_retry"], ["order-service", "upstream_timeout"]],
        "cpu_saturation": []},                         # slow access logs only (durations are not analysed)
}


def load_evaluator():
    spec = importlib.util.spec_from_file_location("evaluate_log_signatures", EVALUATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def iso_s(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def rising(w: dict, levels=None, roles=None) -> list[dict]:
    levels = levels or CAMPAIGN_RULES["alarm_levels"]
    return [s for s in w["signatures"] if s["class"] in CAMPAIGN_RULES["rising_classes"] and s["level"] in levels
            and (roles is None or s["role"] in roles)]


def label_of(w: dict) -> str:
    return w["injection"]["scenario_id"] if w["injection"] else "none"


def profiles(windows: list[dict], roles=None) -> dict[str, set[str]]:
    by = defaultdict(list)
    for w in windows:
        by[label_of(w)].append({s["signature_id"] for s in rising(w, roles=roles)})
    out = {}
    for lab, sets in by.items():
        need = max(1, math.ceil(CAMPAIGN_RULES["profile_min_share"] * len(sets)))
        c = Counter(x for s in sets for x in s)
        out[lab] = {k for k, n in c.items() if n >= need}
    return out


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 0.0


def classify_loo(windows: list[dict], roles=None) -> list[dict]:
    rows = []
    for i, w in enumerate(windows):
        r = {s["signature_id"] for s in rising(w, roles=roles)}
        if not r:
            pred, scores = "none", {}
        else:
            prof = profiles([x for j, x in enumerate(windows) if j != i], roles=roles)
            scores = {lab: round(jaccard(r, p), 3) for lab, p in prof.items() if lab != "none" and p}
            best = max(scores.values(), default=0.0)
            top = [lab for lab, v in scores.items() if v == best]
            pred = top[0] if best > 0 and len(top) == 1 else "unknown"
        rows.append({"window": f"{w['dataset']}/{w['id']}", "true": label_of(w), "predicted": pred, "scores": scores})
    return rows


def chronology(w: dict, lab: dict) -> dict | None:
    if not w["injection"]:
        return None
    t0 = iso_s(w["bounds"]["test_start"])
    inj = iso_s(w["injection"]["started_at"]) - t0

    def first(sigs):
        vals = [s["first_seen_offset_s"].get("incident") for s in sigs]
        vals = [v for v in vals if v is not None]
        return round(min(vals) - inj, 1) if vals else None

    det = lab.get("detection") or {}
    first_alert = det.get("first_firing_alert_after_injection")
    return {"injection_offset_s": round(inj, 1),
            "first_rising_signature_after_injection_s": first(rising(w)),
            "first_rising_resource_after_injection_s": first(rising(w, roles={"resource"})),
            "first_rising_symptom_after_injection_s": first(rising(w, roles={"symptom"})),
            "first_firing_alert": first_alert}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evaluate_campaign")
    ap.add_argument("--campaign", type=Path, required=True, help="campaign root (holds datasets/ and log-captures/)")
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--out-root", type=Path, default=None)
    a = ap.parse_args(argv)
    ev_mod = load_evaluator()
    an = ev_mod.load_analyzer()
    campaign = a.campaign.resolve()
    labels_doc = json.loads(a.labels.read_text(encoding="utf-8"))
    labels = {(x["dataset"], x["id"]): x for x in labels_doc["windows"]}

    # captures flagged incomplete by their manifest (or overlapping a telemetry gap) are excluded up front
    excluded = {}
    for ds in {x["dataset"] for x in labels_doc["windows"]}:
        man = json.loads((campaign / "log-captures" / ds / "manifest.json").read_text(encoding="utf-8"))
        for mw in man["windows"]:
            if mw["completeness"] != "complete":
                excluded[(ds, mw["id"])] = f"capture {mw['completeness']}"
    for key, lab in labels.items():
        for gap in lab.get("telemetry_gaps_overlapping", []):
            excluded[key] = f"telemetry gap {gap}"
    kept = dict(labels_doc, windows=[x for k, x in labels.items() if k not in excluded])
    ev = ev_mod.evaluate(an, campaign, kept)
    windows = ev["windows"]
    usable = [w for w in windows if w["category"] in CAMPAIGN_RULES["usable_categories"]]

    per_window = []
    for w in windows:
        lab = labels[(w["dataset"], w["id"])]
        scen = label_of(w)
        r = rising(w)
        targets = CAMPAIGN_RULES["targets"].get(scen, [])
        expected = CAMPAIGN_RULES["catalogue_expected_log_events"].get(scen, [])
        rise_events = {(s["service"], s["event"]) for s in r} | {
            (s["service"], s["event"]) for s in w["signatures"] if s["class"] in CAMPAIGN_RULES["rising_classes"]}
        per_window.append({
            "window": f"{w['dataset']}/{w['id']}", "scenario": scen, "category": w["category"], "flags": w["flags"],
            "usable": w in usable, "duration_s": w["bounds"]["duration_s"],
            "rising": [s["signature_id"] for s in r],
            "rising_on_distinct_request_ids": [s["signature_id"] for s in w["signatures"]
                                               if s["class_on_distinct_request_ids"] in CAMPAIGN_RULES["rising_classes"]
                                               and s["level"] in CAMPAIGN_RULES["alarm_levels"]],
            "falling": [s["signature_id"] for s in w["signatures"] if s["class"] in ("DOWN", "GONE")],
            "detected_by_logs": bool(r),
            "localised_on_target": bool(targets) and any(s["service"] in targets for s in r),
            "catalogue_expected_events": {f"{svc}|{evt}": (svc, evt) in rise_events for svc, evt in expected},
            "chronology": chronology(w, lab),
            "inbound_gateway_requests": w["inbound_gateway_requests"],
            "measured_traffic": lab.get("measured_traffic"),
            "alerts": w["prometheus"]["alerts"],
        })

    # groups and counts
    groups = defaultdict(list)
    for pw in per_window:
        if pw["usable"]:
            groups[pw["scenario"]].append(pw)
    counts = {}
    for scen, pws in sorted(groups.items()):
        n = len(pws)
        k_det = sum(p["detected_by_logs"] for p in pws)
        k_loc = sum(p["localised_on_target"] for p in pws)
        counts[scen] = {"n": n, "windows": [p["window"] for p in pws],
                        "with_rising_signature": k_det, "interval_95": ev_mod.clopper_pearson(k_det, n),
                        "localised_on_target": k_loc if scen != "none" else None}
    prof = profiles(usable)
    discriminating = {}
    for scen, p in prof.items():
        if scen == "none":
            continue
        others = [w for w in usable if label_of(w) != scen]
        seen_elsewhere = {s["signature_id"] for w in others for s in rising(w)}
        discriminating[scen] = sorted(p - seen_elsewhere)
    in_controls = Counter(s for pw in per_window if pw["usable"] and pw["scenario"] == "none" for s in pw["rising"])
    loo = classify_loo(usable)
    confusion = defaultdict(Counter)
    for row in loo:
        confusion[row["true"]][row["predicted"]] += 1
    loo_res = classify_loo(usable, roles={"resource"})
    confusion_res = defaultdict(Counter)
    for row in loo_res:
        confusion_res[row["true"]][row["predicted"]] += 1
    shared = defaultdict(set)
    for scen, p in prof.items():
        for s in p:
            shared[s].add(scen)
    out = {
        "campaign_eval_version": CAMPAIGN_EVAL_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "script": {"path": Path(__file__).resolve().relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(Path(__file__).resolve())},
        "evaluator": {"path": EVALUATOR.relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(EVALUATOR),
                      "version": ev_mod.EVAL_VERSION, "quality_rules": ev_mod.QUALITY_RULES},
        "analyzer": {"sha256": sha256(ev_mod.ANALYZER), "rules_version": an.RULES_VERSION},
        "labels": {"path": str(a.labels), "sha256": sha256(a.labels.resolve())},
        "inputs": ev["inputs"], "rules": CAMPAIGN_RULES,
        "excluded_before_analysis": {f"{k[0]}/{k[1]}": v for k, v in excluded.items()},
        "per_window": per_window, "counts_by_scenario": counts,
        "profiles": {k: sorted(v) for k, v in prof.items()},
        "signatures_in_profiles_of_several_scenarios": {k: sorted(v) for k, v in shared.items() if len(v) > 1},
        "discriminating": discriminating,
        "rising_in_controls": dict(in_controls),
        "loo_classification": loo,
        "confusion": {t: dict(c) for t, c in sorted(confusion.items())},
        "loo_classification_resource_only": loo_res,
        "confusion_resource_only": {t: dict(c) for t, c in sorted(confusion_res.items())},
        "windows_full": windows,
    }
    out_root = (a.out_root or campaign / "results" / "campaign-eval").resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        d = out_root / (stamp if n == 0 else f"{stamp}-{n}")
        try:
            d.mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise SystemExit("could not create a new output directory")
    with (d / "campaign_evaluation.json").open("x", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    write_md(d / "campaign_evaluation.md", out)
    print(d)
    return 0


def write_md(path: Path, o: dict) -> None:
    L = [f"# Campaign evaluation ({o['campaign_eval_version']})", "",
         f"Generated {o['generated_at']}; script sha256 `{o['script']['sha256'][:12]}`, evaluator `{o['evaluator']['sha256'][:12]}`, "
         f"analyzer `{o['analyzer']['sha256'][:12]}` ({o['analyzer']['rules_version']}).", "",
         "> Counts of windows with exact 95 % intervals. Exploratory thresholds; correlation is not causation.", ""]
    if o["excluded_before_analysis"]:
        L += ["Excluded before analysis: " + ", ".join(f"{k} ({v})" for k, v in o["excluded_before_analysis"].items()), ""]
    L += ["## Windows", "", "| window | scenario | category | usable | rising (ERROR/WARN) | localised | expected log events rising | chronology (s after injection: first sig / resource / symptom; first firing alert) |",
          "|---|---|---|---|---|---|---|---|"]
    for p in o["per_window"]:
        ch = p["chronology"]
        chs = "-" if not ch else (f"{ch['first_rising_signature_after_injection_s']} / {ch['first_rising_resource_after_injection_s']} / "
                                  f"{ch['first_rising_symptom_after_injection_s']}; "
                                  f"{(ch['first_firing_alert'] or {}).get('alertname', 'none')} "
                                  f"{(ch['first_firing_alert'] or {}).get('after_injection_s', '')}")
        exp = ", ".join(f"{k}:{'yes' if v else 'no'}" for k, v in p["catalogue_expected_events"].items()) or "-"
        L.append(f"| {p['window']} | {p['scenario']} | {p['category']} | {'yes' if p['usable'] else 'no'} | {len(p['rising'])} | "
                 f"{p['localised_on_target'] if p['scenario'] != 'none' else '-'} | {exp} | {chs} |")
    L += ["", "## Counts by scenario (usable windows)", "", "| scenario | n | ≥1 rising signature | 95 % | localised on target |", "|---|---|---|---|---|"]
    for s, c in o["counts_by_scenario"].items():
        L.append(f"| {s} | {c['n']} | {c['with_rising_signature']} | {c['interval_95']} | {c['localised_on_target']} |")
    L += ["", "## Profiles (rising in >= half of a scenario's usable windows)", ""]
    for s, p in o["profiles"].items():
        L.append(f"- **{s}**: " + (", ".join(f"`{x}`" for x in p) or "empty"))
    L += ["", "## Discriminating signatures (in the profile, rising nowhere else)", ""]
    for s, p in o["discriminating"].items():
        L.append(f"- **{s}**: " + (", ".join(f"`{x}`" for x in p) or "none"))
    L += ["", "Shared by several profiles: " + (", ".join(f"`{k}` ({', '.join(v)})" for k, v in
                                                        o["signatures_in_profiles_of_several_scenarios"].items()) or "none"),
          "", "Rising in usable controls: " + (", ".join(f"`{k}` ×{v}" for k, v in o["rising_in_controls"].items()) or "none"), "",
          "## Leave-one-out nearest-profile classification (counts)", ""]
    for title, key, rows in (("all rising ERROR/WARN signatures", "confusion", o["loo_classification"]),
                             ("resource-role signatures only", "confusion_resource_only",
                              o["loo_classification_resource_only"])):
        labels = sorted({r["true"] for r in rows} | {r["predicted"] for r in rows})
        L += [f"*{title}*", "", "| true \\ predicted | " + " | ".join(labels) + " |", "|---|" + "---|" * len(labels)]
        for t, c in o[key].items():
            L.append(f"| {t} | " + " | ".join(str(c.get(p, 0)) for p in labels) + " |")
        L.append("")
    L += ["", "## Rules", "", "```json", json.dumps(o["rules"], indent=1), "```", ""]
    with path.open("x", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L))


if __name__ == "__main__":
    raise SystemExit(main())
