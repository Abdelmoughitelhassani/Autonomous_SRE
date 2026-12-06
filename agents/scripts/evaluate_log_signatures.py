"""Offline evaluation of log signatures across labelled windows (never calls Loki, Prometheus, a network or an LLM).

    python -I -B scripts/evaluate_log_signatures.py --labels eval-data/datasets/retained-2026-10-17/window_labels.json
                                                    [--eval-data DIR] [--out-root DIR]

Reuses ``analyze_log_signatures.py`` unchanged (imported read-only, same rules ``log-signatures-1``) for the
per-window signatures, and adds what a cross-window evaluation needs:

  * evaluator-only labels (``window_labels.json``: injections, previous runs, traffic-generator starts, built
    from the restricted ground-truth plane) - used for labelling only, never as evidence;
  * confounders: Prometheus ``ALERTS`` recorded in each window's ``capture.json.gz`` (baseline and test
    ranges), inbound gateway request volume from the application logs, cooldown / warm-up / telemetry gap;
  * a per-request normalised ratio and a second classification on distinct request_ids (retries collapse);
  * a nuanced window category (no binary incident/healthy) and cross-window tables with denominators.

Every capture is verified first (manifest SHA-256, row counts, bounds, equal durations - by the analyzer),
plus the SHA-256 of each Prometheus capture and the agreement of its window with incident.json and the manifest.

QUALITY_RULES were written on 2026-10-21 after a chronology audit of 17 October (simulator events, alert
timelines, traffic restarts) but BEFORE the log signatures of the retained windows were computed.  The
signature thresholds themselves were explored on the six groq windows: nothing here is validated on an
independent set, and all rates below are descriptive counts with exact binomial intervals.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

sys.dont_write_bytecode = True          # importing the analyzer must not create __pycache__ in the repo

EVAL_VERSION = "log-signature-eval-1"
AGENTS_DIR = Path(__file__).resolve().parents[1]
ANALYZER = Path(__file__).resolve().with_name("analyze_log_signatures.py")
DEFAULT_EVAL_DATA = AGENTS_DIR / "eval-data"
DEFAULT_OUT_ROOT = DEFAULT_EVAL_DATA / "reports" / "retained-2026-10-17" / "evaluations"

QUALITY_RULES = {
    "cooldown_s": 600,              # baseline must start >= 10 min after the previous scenario stop
    "traffic_warmup_s": 300,        # ... and >= 5 min after the traffic generator (re)started
    "post_gap_s": 600,              # ... and >= 10 min after a telemetry gap (host suspension)
    "traffic_shift_log2": math.log2(1.25),   # |log2(inbound gateway requests test/baseline)| above this: flag
    "rid_coverage_min": 0.9,        # request_id-based class only if >= 90 % of the rows carry a request_id
}
ALERT_QUERY = 'ALERTS{alertstate=~"firing|pending"}'
RISING, FALLING = ("NEW", "UP"), ("DOWN", "GONE")
CATEGORY_ORDER = ("injected_clean", "injected_confounded", "control_clean", "control_confounded",
                  "control_spontaneous_anomaly", "excluded_contaminated")


def load_analyzer():
    spec = importlib.util.spec_from_file_location("analyze_log_signatures", ANALYZER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def iso_s(ts: str) -> int:
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())


def clopper_pearson(k: int, n: int, conf: float = 0.95) -> list[float] | None:
    """Exact two-sided interval by bisection on the binomial CDF (no scipy)."""
    if n == 0:
        return None
    alpha = (1 - conf) / 2

    def cdf(x: int, p: float) -> float:
        return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(x + 1))

    def solve(f) -> float:
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) else (lo, mid)
        return round((lo + hi) / 2, 3)

    lower = 0.0 if k == 0 else solve(lambda p: 1 - cdf(k - 1, p) < alpha)
    upper = 1.0 if k == n else solve(lambda p: cdf(k, p) > alpha)
    return [lower, upper]


def prometheus_context(capture_path: Path, window: dict) -> dict:
    """Alerts recorded in the capture for the baseline and test ranges (15 s samples, both bounds inclusive)."""
    cap = json.loads(gzip.open(capture_path).read())
    start, end = iso_s(window["incident_window"]["start"]), iso_s(window["incident_window"]["end"])
    base_start = start - (end - start)
    meta_window = cap["meta"]["window"]
    if (iso_s(meta_window["start"]), iso_s(meta_window["end"])) != (start, end):
        raise SystemExit(f"{capture_path}: capture window {meta_window} != manifest window")
    segments = {}
    for seg, (a, b) in {"baseline": (base_start, start), "test": (start, end)}.items():
        hit = [i for i in cap["interactions"] if i["path"] == "/api/v1/query_range"
               and i["params"].get("query") == ALERT_QUERY
               and (round(float(i["params"]["start"])), round(float(i["params"]["end"]))) == (a, b)]
        if len(hit) != 1:
            raise SystemExit(f"{capture_path}: expected one ALERTS range for {seg}, found {len(hit)}")
        alerts = []
        for s in json.loads(hit[0]["body"])["data"]["result"]:
            m = s["metric"]
            subject = m.get("service") or m.get("job") or m.get("container_name") or "platform"
            ts = [float(t) for t, _ in s["values"]]
            alerts.append({"alertname": m.get("alertname"), "state": m.get("alertstate"), "subject": subject,
                           "samples": len(ts), "first_offset_s": round(min(ts) - start), "last_offset_s": round(max(ts) - start)})
        segments[seg] = sorted(alerts, key=lambda x: (x["state"], x["alertname"], x["subject"]))
    return {"capture_id": cap["meta"]["capture_id"], "capture_sha256": sha256(capture_path),
            "source": cap["meta"]["source"], "alerts": segments}


def quality(label: dict, ctx: dict, gateway: dict) -> tuple[str, list[str]]:
    base_start = iso_s(label["baseline_start"])
    inj = label["injection"]
    flags = []
    own = {inj["run_id"]} if inj else set()
    foreign = [r for r in label["runs_active_during_window"] if r not in own]
    contaminated = bool(foreign) or bool(inj and iso_s(inj["started_at"]) < iso_s(label["test_start"]))
    prev = label["previous_scenario_stop_before_baseline"]
    if prev and base_start - iso_s(prev["ts"]) < QUALITY_RULES["cooldown_s"]:
        flags.append("short_cooldown")
    traffic = label["last_traffic_generator_start_before_baseline"]
    if traffic and base_start - iso_s(traffic["ts"]) < QUALITY_RULES["traffic_warmup_s"]:
        flags.append("traffic_warmup")
    gap = label.get("_telemetry_gap_end")
    if gap and 0 <= base_start - iso_s(gap) < QUALITY_RULES["post_gap_s"]:
        flags.append("post_telemetry_gap")
    alerts = ctx["alerts"]
    for seg in ("baseline", "test"):
        states = {a["state"] for a in alerts[seg]}
        if "firing" in states:
            flags.append(f"alerts_firing_{seg}")
        if "pending" in states:
            flags.append(f"alerts_pending_{seg}")
        if any(a["alertname"] == "ServiceDown" for a in alerts[seg]):
            flags.append(f"service_down_alert_{seg}")
    shift = math.log2((gateway["test"] + 0.5) / (gateway["baseline"] + 0.5))
    if abs(shift) > QUALITY_RULES["traffic_shift_log2"]:
        flags.append("traffic_shift")
    if contaminated:
        flags.insert(0, "contaminated")
        return "excluded_contaminated", flags
    structural = {"short_cooldown", "traffic_warmup", "post_telemetry_gap"}
    if inj:
        confounded = structural | {"alerts_firing_baseline", "service_down_alert_baseline"}
        return ("injected_confounded" if confounded & set(flags) else "injected_clean"), flags
    if {"alerts_firing_baseline", "alerts_firing_test", "service_down_alert_baseline", "service_down_alert_test"} & set(flags):
        return "control_spontaneous_anomaly", flags
    return ("control_confounded" if structural & set(flags) else "control_clean"), flags


def enrich(an, sig: dict, req: dict) -> dict:
    lr_req = sig["log2_ratio"] - math.log2((req["test"] + 0.5) / (req["baseline"] + 0.5))
    rows = sig["baseline_count"] + sig["incident_count"]
    coverage = 1 - sig["rows_without_request_id"] / rows if rows else 0.0
    rid_class = None
    if coverage >= QUALITY_RULES["rid_coverage_min"]:
        ri, rb = sig["distinct_request_ids"]["incident"], sig["distinct_request_ids"]["baseline"]
        lr = math.log2((ri + an.SMOOTHING) / (rb + an.SMOOTHING))
        rid_class = an.classify(ri, rb, lr, an.binom_two_sided_half(ri, rb))
    return {"log2_ratio_per_request": round(lr_req, 3), "request_id_coverage": round(coverage, 3),
            "class_on_distinct_request_ids": rid_class}


def evaluate(an, eval_data: Path, labels_doc: dict) -> dict:
    gap = labels_doc.get("telemetry_gap_17_oct") or {}
    gap_end = gap.get("last_minute_without_logs")
    by_dataset = defaultdict(list)
    for lab in labels_doc["windows"]:
        lab = dict(lab, _telemetry_gap_end=gap_end)
        by_dataset[lab["dataset"]].append(lab)
    windows, inputs = [], {}
    for ds, labs in by_dataset.items():
        captures = eval_data / "log-captures" / ds
        manifest = json.loads((captures / "manifest.json").read_text(encoding="utf-8"))
        inputs[ds] = {"manifest_sha256": sha256(captures / "manifest.json")}
        declared = {}
        for wid, reason in an.DECLARED_BASELINE_CONTAMINATION.items():
            if any(lab["id"] == wid for lab in labs):
                if not any(isinstance(x, str) and x.startswith(f"{wid}:") and "contaminated" in x
                           for x in manifest.get("limits", [])):
                    raise SystemExit(f"{wid} declared contaminated but the manifest does not say so")
                declared[wid] = reason
        for lab in labs:
            try:
                window, rows, info = an.load_window(captures, manifest, lab["id"])
            except an.FormatError as exc:
                raise SystemExit(f"format error, nothing written: {exc}") from exc
            b = info["bounds"]
            if (b["baseline_start_ns"] // 10**9, b["incident_start_ns"] // 10**9, b["incident_end_ns"] // 10**9) != (
                    iso_s(lab["baseline_start"]), iso_s(lab["test_start"]), iso_s(lab["test_end"])):
                raise SystemExit(f"{ds}/{lab['id']}: label bounds differ from the capture manifest")
            result = an.analyse_window(lab["id"], window, rows, info, declared)
            gateway = Counter(r["segment"] for r in rows
                              if r["service_name"] == "api-gateway" and r["event"] == "http_request")
            req = {"baseline": gateway["baseline"], "test": gateway["incident"]}
            ctx = prometheus_context(eval_data / "datasets" / ds / "windows" / lab["id"] / "capture.json.gz", window)
            category, flags = quality(lab, ctx, req)
            for sig in result["signatures"]:
                sig.update(enrich(an, sig, req))
            inj = lab["injection"]
            windows.append({
                "dataset": ds, "id": lab["id"], "category": category, "flags": flags,
                "injection": ({k: inj[k] for k in ("scenario_id", "run_id", "started_at", "stopped_at")} | {
                    "offset_from_test_start_s": iso_s(inj["started_at"]) - iso_s(lab["test_start"])} if inj else None),
                "bounds": {"baseline_start": lab["baseline_start"], "test_start": lab["test_start"],
                           "test_end": lab["test_end"], "duration_s": b["duration_s"]},
                "previous_scenario_stop_s_before_baseline": (iso_s(lab["baseline_start"]) -
                    iso_s(lab["previous_scenario_stop_before_baseline"]["ts"])
                    if lab["previous_scenario_stop_before_baseline"] else None),
                "traffic_generator_start_s_before_baseline": (iso_s(lab["baseline_start"]) -
                    iso_s(lab["last_traffic_generator_start_before_baseline"]["ts"])
                    if lab["last_traffic_generator_start_before_baseline"] else None),
                "inbound_gateway_requests": req,
                "inbound_gateway_log2_ratio": round(math.log2((req["test"] + 0.5) / (req["baseline"] + 0.5)), 3),
                "analyzer": {k: result[k] for k in ("input", "contrast_quality", "contrast_components", "volume",
                                                     "class_counts", "request_id_overlap_rising")},
                "prometheus": ctx, "signatures": result["signatures"]})
    return {"windows": windows, "inputs": inputs}


def aggregate(windows: list[dict]) -> dict:
    cats = {c: [w for w in windows if w["category"] == c] for c in CATEGORY_ORDER}
    sig_rows: dict[str, dict] = {}
    for w in windows:
        for s in w["signatures"]:
            row = sig_rows.setdefault(s["signature_id"], {"signature_id": s["signature_id"], "family": s["family"],
                                                          "role": s["role"], "level": s["level"], "by_window": {}})
            row["by_window"][f"{w['dataset']}/{w['id']}"] = {"class": s["class"], "rid_class": s["class_on_distinct_request_ids"],
                                                              "I": s["incident_count"], "B": s["baseline_count"]}
    table = []
    for row in sig_rows.values():
        counts = {}
        for c, ws in cats.items():
            keys = [f"{w['dataset']}/{w['id']}" for w in ws]
            got = [row["by_window"].get(k, {}) for k in keys]
            counts[c] = {"n": len(keys), "rising": sum(g.get("class") in RISING for g in got),
                         "rising_on_request_ids": sum(g.get("rid_class") in RISING for g in got),
                         "falling": sum(g.get("class") in FALLING for g in got)}
        row["counts"] = counts
        if any(v["rising"] or v["falling"] for v in counts.values()):
            table.append(row)
    usable_inj = ("injected_clean", "injected_confounded")
    controls = ("control_clean", "control_confounded", "control_spontaneous_anomaly")
    n_inj = sum(len(cats[c]) for c in usable_inj)

    def rising_in(row, group):
        return sum(row["counts"][c]["rising"] for c in group)

    candidates = [r["signature_id"] for r in table if n_inj and rising_in(r, usable_inj) == n_inj and rising_in(r, controls) == 0]
    in_controls = sorted({r["signature_id"] for r in table if rising_in(r, controls)})

    def alarm(w, roles=None):
        return [s["signature_id"] for s in w["signatures"] if s["class"] in RISING and s["level"] in ("ERROR", "WARNING", "CRITICAL")
                and (roles is None or s["role"] in roles)]

    per_group = {}
    for name, group in {"injected_clean": ("injected_clean",), "injected_usable": usable_inj,
                        "control_clean": ("control_clean",), "control_confounded": ("control_confounded",),
                        "control_spontaneous_anomaly": ("control_spontaneous_anomaly",), "controls_all": controls,
                        "excluded_contaminated": ("excluded_contaminated",)}.items():
        ws = [w for c in group for w in cats[c]]
        any_alarm = sum(bool(alarm(w)) for w in ws)
        resource_alarm = sum(bool(alarm(w, {"resource"})) for w in ws)
        per_group[name] = {"windows": [f"{w['dataset']}/{w['id']}" for w in ws], "n": len(ws),
                           "with_rising_error_or_warning_signature": any_alarm,
                           "interval_95": clopper_pearson(any_alarm, len(ws)),
                           "with_rising_resource_signature": resource_alarm,
                           "interval_95_resource": clopper_pearson(resource_alarm, len(ws))}
    table.sort(key=lambda r: (-rising_in(r, usable_inj), rising_in(r, controls), r["signature_id"]))
    return {"signature_table": table, "candidates_rising_in_all_injected_and_no_control": candidates,
            "signatures_rising_in_some_control": in_controls, "window_groups": per_group,
            "alarms_per_window": {f"{w['dataset']}/{w['id']}": alarm(w) for w in windows}}


def write_markdown(path: Path, res: dict) -> None:
    W = res["windows"]
    L = [f"# Log-signature evaluation ({res['eval_version']})", "",
         f"Generated {res['generated_at']}; analyzer `{res['analyzer']['path']}` rules `{res['analyzer']['rules_version']}` "
         f"(sha256 `{res['analyzer']['sha256'][:12]}`), evaluator sha256 `{res['script']['sha256'][:12]}`.", "",
         "> Descriptive, exploratory results. Thresholds were explored on the groq windows; nothing is validated on an "
         "independent set. Correlation is not causation; no signature is a root-cause attribution.", "",
         "## Windows", "",
         "| window | category | flags | inj. offset (s) | prev. stop (s before baseline) | gateway req B→T | rising ERROR/WARN |",
         "|---|---|---|---|---|---|---|"]
    for w in W:
        inj = w["injection"]["offset_from_test_start_s"] if w["injection"] else "-"
        req = w["inbound_gateway_requests"]
        L.append(f"| {w['dataset']}/{w['id']} | **{w['category']}** | {', '.join(w['flags']) or '-'} | {inj} | "
                 f"{w['previous_scenario_stop_s_before_baseline']} | {req['baseline']}→{req['test']} | "
                 f"{len(res['aggregate']['alarms_per_window'][w['dataset'] + '/' + w['id']])} |")
    L += ["", "## Alerts recorded by Prometheus (capture.json.gz)", ""]
    for w in W:
        for seg in ("baseline", "test"):
            al = w["prometheus"]["alerts"][seg]
            if al:
                L.append(f"- {w['dataset']}/{w['id']} {seg}: " + "; ".join(
                    f"{a['alertname']}[{a['state']}]{{{a['subject']}}} {a['first_offset_s']}..{a['last_offset_s']} s" for a in al))
    g = res["aggregate"]["window_groups"]
    L += ["", "## Window groups (counts, exact 95 % intervals)", "",
          "| group | n | ≥1 rising ERROR/WARN signature | 95 % | ≥1 rising resource signature | 95 % |", "|---|---|---|---|---|---|"]
    for name, v in g.items():
        L.append(f"| {name} | {v['n']} | {v['with_rising_error_or_warning_signature']} | {v['interval_95']} | "
                 f"{v['with_rising_resource_signature']} | {v['interval_95_resource']} |")
    L += ["", "## Signatures (rising = NEW/UP; counts are windows)", "",
          "| signature | role | " + " | ".join(CATEGORY_ORDER) + " |", "|---|---|" + "---|" * len(CATEGORY_ORDER)]
    for r in res["aggregate"]["signature_table"]:
        cells = [f"{r['counts'][c]['rising']}↑ {r['counts'][c]['falling']}↓ /{r['counts'][c]['n']}" for c in CATEGORY_ORDER]
        L.append(f"| `{r['signature_id']}` | {r['role']} | " + " | ".join(cells) + " |")
    L += ["", "Candidates rising in every usable injected window and in no control: " +
          (", ".join(f"`{x}`" for x in res["aggregate"]["candidates_rising_in_all_injected_and_no_control"]) or "none"),
          "", "Signatures rising in at least one control: " +
          (", ".join(f"`{x}`" for x in res["aggregate"]["signatures_rising_in_some_control"]) or "none"), ""]
    L += ["## Rising signatures per window", ""]
    for k, v in res["aggregate"]["alarms_per_window"].items():
        L.append(f"- {k}: " + (", ".join(f"`{x}`" for x in v) or "none"))
    L += ["", "## Quality rules", "", "```json", json.dumps(res["quality_rules"], indent=1), "```", ""]
    with path.open("x", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evaluate_log_signatures")
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--eval-data", type=Path, default=DEFAULT_EVAL_DATA)
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    a = ap.parse_args(argv)
    an = load_analyzer()
    labels_doc = json.loads(a.labels.read_text(encoding="utf-8"))
    ev = evaluate(an, a.eval_data.resolve(), labels_doc)
    res = {
        "eval_version": EVAL_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "script": {"path": Path(__file__).resolve().relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(Path(__file__).resolve())},
        "analyzer": {"path": ANALYZER.relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(ANALYZER),
                     "rules_version": an.RULES_VERSION},
        "labels": {"path": a.labels.resolve().relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(a.labels.resolve())},
        "inputs": ev["inputs"], "quality_rules": QUALITY_RULES,
        "category_definitions": {
            "injected_clean": "known injection in the test segment, no contamination, no short cooldown / warm-up / "
                              "post-gap, no firing or ServiceDown alert in the baseline",
            "injected_confounded": "known injection, not contaminated, but at least one of those confounders",
            "control_clean": "no injection, no firing or ServiceDown alert, no structural confounder (pending alerts "
                             "and traffic shift are reported as flags only)",
            "control_confounded": "no injection, no firing alert, but short cooldown / warm-up / post-gap",
            "control_spontaneous_anomaly": "no injection, but a firing or ServiceDown alert in the window: NOT healthy",
            "excluded_contaminated": "another run active in the window or the injection started before the test segment"},
        "windows": ev["windows"],
    }
    res["aggregate"] = aggregate(ev["windows"])
    out_root = a.out_root.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        out = out_root / (stamp if n == 0 else f"{stamp}-{n}")
        try:
            out.mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise SystemExit("could not create a new output directory")
    with (out / "evaluation.json").open("x", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
        f.write("\n")
    write_markdown(out / "evaluation.md", res)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
