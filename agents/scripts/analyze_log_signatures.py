"""Offline log-signature analysis of captured evaluation windows (never calls Loki, a network or an LLM).

    python -I scripts/analyze_log_signatures.py [--captures DIR] [--out-root DIR] [--windows pass1 pass2 ...]

Reads only ``<captures>/manifest.json`` and ``<captures>/<window>/app_logs.jsonl.gz`` (normalised application
logs).  The raw files and the restricted streams are never opened; free-text fields (message, json_line,
attrs other than a numeric whitelist) never reach the outputs.  Every capture's SHA-256 and row count are
checked against the manifest before it is analysed.

Writes ``signatures.json`` and ``summary.md`` into a new timestamped directory under ``--out-root``; an
existing directory is never reused or overwritten.

Rules (RULES_VERSION, fixed before running on these windows, not tuned on the results):
  * baseline = [start - d, start), incident = [start, end] (d = incident duration; both must be equal);
  * signature key = service | event | level + qualifiers: ``status`` for http_request,
    ``code`` / ``target`` / ``error_type`` for every other event; a non-identifier event -> ``_stdlib_text``;
  * exact two-sided binomial test of incident vs baseline counts under equal rates (equal durations -> p=0.5);
  * lr = log2((I + 0.5) / (B + 0.5)); lr_volume = lr - log2((V_I + 0.5) / (V_B + 0.5)), V = service log volume;
  * NEW: B = 0, I >= 5, p < 1e-3 | UP: lr >= 1, I >= 5, p < 1e-3 | GONE: I = 0, B >= 5, p < 1e-3 |
    DOWN: lr <= -1, B >= 5, p < 1e-3 | otherwise none.
Classes are descriptive contrasts.  No signature is a root-cause attribution, and nothing here can say
whether a signature is specific to a fault type (the captured dataset holds a single scenario).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

RULES_VERSION = "log-signatures-1"
AGENTS_DIR = Path(__file__).resolve().parents[1]
DEFAULT_CAPTURES = AGENTS_DIR / "eval-data" / "log-captures" / "groq-2026-10-17"
DEFAULT_OUT_ROOT = AGENTS_DIR / "eval-data" / "log-analyses" / "groq-2026-10-17"

APP_LOGS = "app_logs.jsonl.gz"
APPLICATION_SERVICES = ("api-gateway", "order-service", "payment-service", "inventory-service")
P_MAX = 1e-3
MIN_COUNT = 5
MIN_ABS_LR = 1.0
SMOOTHING = 0.5
BUCKET_S = 30
MAX_SAMPLES = 3
NUMERIC_ATTRS = ("in_use", "max", "idle")      # pool state: the only attrs copied (min/max per segment)

# Windows whose baseline is known to contain the fault, with where that knowledge comes from.  The flag is
# declared, not inferred from the log contrast, and must be confirmed by the capture manifest.
DECLARED_BASELINE_CONTAMINATION = {
    "pass4": "capture manifest limits: the previous scenario stops inside the baseline and order-service already "
             "logs db_pool_acquire_timeout from the baseline start",
}

IDENT = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
QUALIFIER_VALUE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TRACE_ID = re.compile(r"^[0-9a-f]{32}$")
SPAN_ID = re.compile(r"^[0-9a-f]{16}$")

# Signal families: the log events that describe the same phenomenon as a metric family share its name
# (sre_agents/tools/prometheus/families.py), so a log and a metric of one family are not independent evidence.
#   role "symptom": health, propagation and business consequences -> never a root-cause attribution;
#   role "resource": a resource-level signal of the emitting service -> a candidate to investigate, not a cause.
FAMILY_BY_EVENT: dict[str, tuple[str, str]] = {
    "db_pool_acquire_timeout": ("db_pool", "resource"),
    "db_query_failed": ("db_query", "resource"),
    "readiness_changed": ("health", "symptom"),
    "request_failed": ("http_server", "symptom"),
    "unhandled_exception": ("http_server", "symptom"),
    "dependency_failed": ("http_client", "symptom"),
    "upstream_retry": ("http_client", "symptom"),
    "upstream_timeout": ("http_client", "symptom"),
    "background_job_failed": ("background_jobs", "symptom"),
    "event_published": ("events", "symptom"),
    "event_consumed": ("events", "symptom"),
    "event_processing_failed": ("events", "symptom"),
    "event_consumer_redis_error": ("events", "resource"),
    "payment_provider_error": ("payment_provider", "resource"),
    "payment_provider_timeout": ("payment_provider", "resource"),
}
BUSINESS_PREFIXES = ("checkout_", "order_", "orders_", "payment_", "reservation_", "reservations_", "fulfilment_")
FAMILY_NOTES = {
    "db_pool": "same family as the db_pool metrics (utilisation, acquire timeouts): not independent of them; "
               "an exhausted pool says connections are missing, not why (undersized pool, slow queries, leaks...)",
    "health": "readiness checks go through the service's own dependencies (e.g. its pool): a 'postgres down' "
              "readiness can be a symptom of pool exhaustion, never proof that PostgreSQL is down",
    "http_server": "error responses; code names such as DATABASE_UNAVAILABLE describe what the handler saw, "
                   "not the state of the database",
    "http_client": "a caller observing its dependency's errors: points at the target, symptom at the caller; "
                   "retries multiply counts (use distinct request_ids)",
    "background_jobs": "jobs failing for the same reason as requests; error_type names are not root causes",
    "business": "business outcomes move with traffic and with any fault: consequences only",
    "events": "messaging flow: drops follow upstream failures",
}


class FormatError(Exception):
    """The capture differs from the format this analysis was written for: stop instead of guessing."""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_ts_ns(value: str) -> int:
    """RFC 3339 UTC with up to nanosecond fraction -> integer ns (no float rounding)."""
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", value)
    if not m:
        raise FormatError(f"unexpected timestamp format: {value!r}")
    secs = int(datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC).timestamp())
    return secs * 10**9 + int((m.group(2) or "0").ljust(9, "0"))


def binom_two_sided_half(i: int, b: int) -> float:
    """Exact two-sided binomial p-value of i successes in n = i + b trials with p = 0.5 (symmetric)."""
    n, k = i + b, min(i, b)
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, j) for j in range(k + 1))
    return min(1.0, 2 * tail / 2**n)


def classify(i: int, b: int, lr: float, p: float) -> str:
    if p >= P_MAX:
        return "none"
    if b == 0 and i >= MIN_COUNT:
        return "NEW"
    if i == 0 and b >= MIN_COUNT:
        return "GONE"
    if lr >= MIN_ABS_LR and i >= MIN_COUNT:
        return "UP"
    if lr <= -MIN_ABS_LR and b >= MIN_COUNT:
        return "DOWN"
    return "none"


def family_of(event: str) -> tuple[str, str]:
    if event in FAMILY_BY_EVENT:
        return FAMILY_BY_EVENT[event]
    if event == "http_request":
        return "http_server", "symptom"
    if event.startswith(BUSINESS_PREFIXES):
        return "business", "symptom"
    if event == "_stdlib_text":
        return "unstructured", "unclassified"
    return "other", "unclassified"


def qualifier(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if QUALIFIER_VALUE.match(text) else "_other"


def signature_of(row: dict) -> tuple[str, dict]:
    event = row["event"] if IDENT.match(row["event"]) else "_stdlib_text"
    quals: dict[str, str] = {}
    if event == "http_request":
        if (status := qualifier(row.get("status_code"))) is not None:
            quals["status"] = status
    else:
        attrs = row.get("attrs") or {}
        for name, value in (("code", row.get("code")), ("target", attrs.get("target")),
                            ("error_type", row.get("error_type"))):
            if (q := qualifier(value)) is not None:
                quals[name] = q
    key = "|".join([row["service_name"], event, row["level"]] + [f"{k}={v}" for k, v in quals.items()])
    return key, {"service": row["service_name"], "event": event, "level": row["level"], "qualifiers": quals}


def load_window(captures: Path, manifest: dict, wid: str) -> tuple[dict, list[dict], dict]:
    window = next((w for w in manifest["windows"] if w["id"] == wid), None)
    if window is None:
        raise FormatError(f"{wid}: not in the manifest")
    path = captures / wid / APP_LOGS
    expected = window["files"][APP_LOGS]
    actual_sha = sha256(path)
    if actual_sha != expected["sha256"]:
        raise FormatError(f"{wid}: {APP_LOGS} sha256 {actual_sha} != manifest {expected['sha256']}")

    inc_start = parse_ts_ns(window["incident_window"]["start"])
    inc_end = parse_ts_ns(window["incident_window"]["end"])
    base_start = parse_ts_ns(window["baseline_window"]["start"])
    base_end = parse_ts_ns(window["baseline_window"]["end"])
    if base_end != inc_start or inc_start - base_start != inc_end - inc_start:
        raise FormatError(f"{wid}: baseline is not [start - d, start) with d = incident duration")
    if (inc_end - inc_start) != window["incident_window"]["duration_s"] * 10**9:
        raise FormatError(f"{wid}: incident duration_s does not match its bounds")

    rows = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            row = json.loads(line)
            for field in ("ts_ns", "segment", "service_name", "level", "event"):
                if not isinstance(row.get(field), str) or not row[field]:
                    raise FormatError(f"{wid} row {n}: missing or non-string field {field!r}")
            if row["service_name"] not in APPLICATION_SERVICES:
                raise FormatError(f"{wid} row {n}: non-application service_name {row['service_name']!r}")
            ts = int(row["ts_ns"])
            in_baseline, in_incident = base_start <= ts < inc_start, inc_start <= ts <= inc_end
            if row["segment"] not in ("baseline", "incident") or not (
                    (row["segment"] == "baseline" and in_baseline) or (row["segment"] == "incident" and in_incident)):
                raise FormatError(f"{wid} row {n}: segment {row['segment']!r} inconsistent with ts_ns")
            if row.get("status_code") is not None and not isinstance(row["status_code"], int):
                raise FormatError(f"{wid} row {n}: non-integer status_code")
            if row.get("attrs") is not None and not isinstance(row["attrs"], dict):
                raise FormatError(f"{wid} row {n}: attrs is not an object")
            row["_ts"] = ts
            rows.append(row)
    if len(rows) != expected["entries"]:
        raise FormatError(f"{wid}: {len(rows)} rows != manifest {expected['entries']}")
    bounds = {"baseline_start_ns": base_start, "incident_start_ns": inc_start, "incident_end_ns": inc_end,
              "duration_s": window["incident_window"]["duration_s"]}
    return window, rows, {"path": str(path.relative_to(captures.parent.parent.parent)).replace("\\", "/"),
                          "sha256": actual_sha, "entries": len(rows), "bounds": bounds}


def sample(row: dict, start_ns: int) -> dict:
    out = {"ts": row.get("ts"), "offset_s": round((row["_ts"] - start_ns) / 1e9, 3)}
    for name, pattern in (("request_id", UUID), ("trace_id", TRACE_ID), ("span_id", SPAN_ID)):
        value = row.get(name)
        out[name] = value if isinstance(value, str) and pattern.match(value) else None
    return out


def analyse_window(wid: str, window: dict, rows: list[dict], info: dict, declared: dict) -> dict:
    b = info["bounds"]
    start, d = b["incident_start_ns"], b["duration_s"]
    volume = {s: {"baseline": 0, "incident": 0} for s in APPLICATION_SERVICES}
    sig_meta: dict[str, dict] = {}
    counts: dict[str, Counter] = defaultdict(Counter)
    rids: dict[str, dict[str, set]] = defaultdict(lambda: {"baseline": set(), "incident": set()})
    first_seen: dict[str, dict[str, int]] = defaultdict(dict)
    buckets: dict[str, Counter] = defaultdict(Counter)
    numeric: dict[str, dict[str, dict[str, list]]] = defaultdict(lambda: defaultdict(dict))
    samples: dict[str, list] = defaultdict(list)
    missing_rid = Counter()

    for row in rows:
        seg = row["segment"]
        volume[row["service_name"]][seg] += 1
        key, meta = signature_of(row)
        sig_meta.setdefault(key, meta)
        counts[key][seg] += 1
        rid = row.get("request_id")
        if isinstance(rid, str) and UUID.match(rid):
            rids[key][seg].add(rid)
        else:
            missing_rid[key] += 1
        offset_ns = row["_ts"] - start
        first_seen[key].setdefault(seg, offset_ns)
        buckets[key][math.floor(offset_ns / (BUCKET_S * 10**9)) * BUCKET_S] += 1
        attrs = row.get("attrs") or {}
        for name in NUMERIC_ATTRS:
            value = attrs.get(name)
            if isinstance(value, int | float) and not isinstance(value, bool):
                lo_hi = numeric[key][seg].setdefault(name, [value, value])
                lo_hi[0], lo_hi[1] = min(lo_hi[0], value), max(lo_hi[1], value)
        if seg == "incident" and len(samples[key]) < MAX_SAMPLES:
            samples[key].append(sample(row, start))

    signatures = []
    for key, meta in sig_meta.items():
        i, bc = counts[key]["incident"], counts[key]["baseline"]
        vol = volume[meta["service"]]
        lr = math.log2((i + SMOOTHING) / (bc + SMOOTHING))
        lr_vol = lr - math.log2((vol["incident"] + SMOOTHING) / (vol["baseline"] + SMOOTHING))
        p = binom_two_sided_half(i, bc)
        family, role = family_of(meta["event"])
        signatures.append({
            "signature_id": key, **meta, "family": family, "role": role,
            "baseline_count": bc, "incident_count": i,
            "rate_per_min": {"baseline": round(bc / d * 60, 3), "incident": round(i / d * 60, 3)},
            "distinct_request_ids": {s: len(rids[key][s]) for s in ("baseline", "incident")},
            "rows_without_request_id": missing_rid[key],
            "log2_ratio": round(lr, 3), "log2_ratio_volume_adjusted": round(lr_vol, 3),
            "p_value": float(f"{p:.3g}"), "class": classify(i, bc, lr, p),
            "first_seen_offset_s": {s: round(v / 1e9, 3) for s, v in first_seen[key].items()},
            "time_profile_30s": {str(k): v for k, v in sorted(buckets[key].items())},
            "numeric_attrs": {s: {n: {"min": v[0], "max": v[1]} for n, v in a.items()} for s, a in numeric[key].items()},
            "samples": samples[key],
        })
    order = {"NEW": 0, "UP": 1, "GONE": 2, "DOWN": 3, "none": 4}
    signatures.sort(key=lambda s: (order[s["class"]], s["p_value"], -abs(s["log2_ratio"]), s["signature_id"]))

    rising = [s for s in signatures if s["class"] in ("NEW", "UP")]
    overlap = []
    for a in rising:
        ra = rids[a["signature_id"]]["incident"]
        if not ra:
            continue
        for other in rising:
            if other is a:
                continue
            shared = len(ra & rids[other["signature_id"]]["incident"])
            if shared:
                overlap.append({"from": a["signature_id"], "to": other["signature_id"], "from_request_ids": len(ra),
                                "shared": shared, "share": round(shared / len(ra), 3)})

    observed_contrast = "ok" if rising else "insufficient"
    contamination = declared.get(wid)
    contrast_quality = "baseline_contaminated" if contamination else observed_contrast
    return {
        "id": wid, "scenario_label_from_dataset": window.get("scenario_file"),
        "input": {k: info[k] for k in ("path", "sha256", "entries")}, "bounds": b,
        "contrast_quality": contrast_quality,
        "contrast_components": {"observed": observed_contrast, "declared_baseline_contamination": contamination},
        "volume": volume, "class_counts": dict(Counter(s["class"] for s in signatures)),
        "request_id_overlap_rising": overlap, "signatures": signatures,
    }


def cross_window(windows: list[dict]) -> list[dict]:
    table: dict[str, dict] = {}
    for w in windows:
        for s in w["signatures"]:
            if s["class"] == "none":
                continue
            row = table.setdefault(s["signature_id"], {"signature_id": s["signature_id"], "family": s["family"],
                                                       "role": s["role"], "classes": {}})
            row["classes"][w["id"]] = s["class"]
    usable = [w["id"] for w in windows if w["contrast_quality"] == "ok"]
    for row in table.values():
        row["windows_with_class_among_ok"] = sum(1 for wid in usable if wid in row["classes"])
        row["ok_windows"] = len(usable)
    return sorted(table.values(), key=lambda r: (-r["windows_with_class_among_ok"], r["signature_id"]))


def fmt_counts(s: dict) -> str:
    return f"{s['incident_count']}/{s['baseline_count']} ({s['distinct_request_ids']['incident']})"


def write_summary(path: Path, result: dict) -> None:
    windows = result["windows"]
    lines = [
        f"# Log signatures - {result['dataset']}", "",
        f"Rules `{result['rules_version']}` (fixed before running; see signatures.json `rules`). Generated "
        f"{result['generated_at']} by `{result['script']['path']}` (sha256 `{result['script']['sha256'][:12]}`).",
        "Inputs: normalised application logs only; raw files and restricted streams not opened; no free text copied.",
        "",
        "> Descriptive contrasts only. No signature is a root-cause attribution. All windows come from one "
        "scenario label, so nothing here measures whether a signature is specific to that fault type. The windows "
        "are not an independent test set.", "",
        "## Windows", "",
        "| window | contrast_quality | observed | declared contamination | NEW | UP | DOWN | GONE |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for w in windows:
        cc = w["class_counts"]
        declared = "yes" if w["contrast_components"]["declared_baseline_contamination"] else "no"
        lines.append(f"| {w['id']} | **{w['contrast_quality']}** | {w['contrast_components']['observed']} | {declared} "
                     f"| {cc.get('NEW', 0)} | {cc.get('UP', 0)} | {cc.get('DOWN', 0)} | {cc.get('GONE', 0)} |")
    lines += ["", "## Rising signatures (NEW / UP) per window", "",
              "Cells: incident/baseline count (distinct incident request_ids) and class.", ""]
    rising_ids = sorted({s["signature_id"] for w in windows for s in w["signatures"] if s["class"] in ("NEW", "UP")})
    lines += ["| signature | family / role | " + " | ".join(w["id"] for w in windows) + " |",
              "|---|---|" + "---|" * len(windows)]
    for sid in rising_ids:
        cells, fam = [], ""
        for w in windows:
            s = next((x for x in w["signatures"] if x["signature_id"] == sid), None)
            if s is None:
                cells.append("-")
                continue
            fam = f"{s['family']} / {s['role']}"
            cells.append(f"{s['class'] if s['class'] != 'none' else '·'} {fmt_counts(s)}")
        lines.append(f"| `{sid}` | {fam} | " + " | ".join(cells) + " |")
    lines += ["", "## Falling signatures (DOWN / GONE), with volume-adjusted log2 ratio", "",
              "| window | signature | family | incident/baseline | log2 | log2 volume-adjusted |", "|---|---|---|---|---|---|"]
    for w in windows:
        for s in w["signatures"]:
            if s["class"] in ("DOWN", "GONE"):
                lines.append(f"| {w['id']} | `{s['signature_id']}` | {s['family']} | {s['incident_count']}/"
                             f"{s['baseline_count']} | {s['log2_ratio']} | {s['log2_ratio_volume_adjusted']} |")
    lines += ["", "## Cross-window consistency (among windows with contrast_quality = ok)", "",
              "| signature | role | classed in ok windows | classes |", "|---|---|---|---|"]
    for row in result["cross_window"]:
        classes = ", ".join(f"{k}:{v}" for k, v in sorted(row["classes"].items()))
        lines.append(f"| `{row['signature_id']}` | {row['role']} | {row['windows_with_class_among_ok']}/"
                     f"{row['ok_windows']} | {classes} |")
    lines += ["", "## Request-id overlap between rising signatures (incident)", "",
              "Share of the first signature's distinct request_ids also seen in the second (co-occurrence, not "
              "causality; request_ids are propagated across services).", ""]
    for w in windows:
        for o in w["request_id_overlap_rising"]:
            if o["share"] >= 0.5:
                lines.append(f"- {w['id']}: `{o['from']}` -> `{o['to']}`: {o['shared']}/{o['from_request_ids']} "
                             f"({o['share']:.0%})")
    lines += ["", "## Contrast warnings", ""]
    for w in windows:
        if w["contrast_quality"] != "ok":
            declared = w["contrast_components"]["declared_baseline_contamination"]
            lines.append(f"- **{w['id']}: {w['contrast_quality']}** (observed contrast: "
                         f"{w['contrast_components']['observed']}). {declared + '. ' if declared else ''}Its counts are kept as "
                         "descriptive data; its classes must not be read as an incident signature.")
            for s in w["signatures"]:
                if s["level"] in ("ERROR", "WARNING") and s["baseline_count"] >= MIN_COUNT:
                    lines.append(f"  - `{s['signature_id']}` already {s['baseline_count']} in baseline "
                                 f"(incident {s['incident_count']}); 30 s profile {s['time_profile_30s']}")
    lines += ["", "## Family notes (symptoms vs resource signals)", ""]
    lines += [f"- **{k}**: {v}" for k, v in FAMILY_NOTES.items()]
    lines += ["", "## Limits", "", *[f"- {x}" for x in result["limits"]], ""]
    with path.open("x", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def new_output_dir(out_root: Path) -> Path:
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        candidate = out_root / (stamp if n == 0 else f"{stamp}-{n}")
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError(f"could not create a new output directory under {out_root}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="analyze_log_signatures")
    ap.add_argument("--captures", type=Path, default=DEFAULT_CAPTURES)
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    ap.add_argument("--windows", nargs="*", help="default: every window of the manifest")
    args = ap.parse_args(argv)

    captures = args.captures.resolve()
    manifest = json.loads((captures / "manifest.json").read_text(encoding="utf-8"))
    wids = args.windows or [w["id"] for w in manifest["windows"]]
    declared = {}
    for wid, reason in DECLARED_BASELINE_CONTAMINATION.items():
        if wid not in wids:
            continue
        if not any(isinstance(x, str) and x.startswith(f"{wid}:") and "contaminated" in x for x in manifest["limits"]):
            print(f"error: {wid} is declared contaminated but the manifest limits do not say so", file=sys.stderr)
            return 2
        declared[wid] = reason

    try:
        loaded = [load_window(captures, manifest, wid) for wid in wids]
    except FormatError as exc:
        print(f"format error, nothing written: {exc}", file=sys.stderr)
        return 2
    windows = [analyse_window(wid, w, rows, info, declared) for wid, (w, rows, info) in zip(wids, loaded, strict=True)]

    script = Path(__file__).resolve()
    result = {
        "dataset": captures.name, "rules_version": RULES_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "script": {"path": script.relative_to(AGENTS_DIR).as_posix(), "sha256": sha256(script)},
        "manifest_sha256": sha256(captures / "manifest.json"),
        "rules": {
            "baseline": "[start - d, start); incident: [start, end]; equal durations required",
            "key": "service|event|level + status (http_request) or code/target/error_type (other events); "
                   "non-identifier event -> _stdlib_text; non-identifier qualifier value -> _other",
            "test": "exact two-sided binomial, p = 0.5 (equal durations)",
            "log2_ratio": f"log2((I + {SMOOTHING}) / (B + {SMOOTHING}))",
            "log2_ratio_volume_adjusted": "log2_ratio - log2((V_I + 0.5) / (V_B + 0.5)), V = service log lines",
            "classes": {"NEW": f"B = 0, I >= {MIN_COUNT}, p < {P_MAX}", "UP": f"lr >= {MIN_ABS_LR}, I >= {MIN_COUNT}, "
                        f"p < {P_MAX}", "GONE": f"I = 0, B >= {MIN_COUNT}, p < {P_MAX}",
                        "DOWN": f"lr <= -{MIN_ABS_LR}, B >= {MIN_COUNT}, p < {P_MAX}"},
            "contrast_quality": "baseline_contaminated if declared (and confirmed by the manifest); otherwise "
                                "insufficient if no NEW/UP signature; otherwise ok",
            "numeric_attrs": list(NUMERIC_ATTRS), "samples": f"<= {MAX_SAMPLES} incident ids, no text",
        },
        "families": {"by_event": {k: {"family": v[0], "role": v[1]} for k, v in FAMILY_BY_EVENT.items()},
                     "http_request": "http_server/symptom", "business_prefixes": list(BUSINESS_PREFIXES),
                     "notes": FAMILY_NOTES},
        "limits": [
            "Six windows of a single scenario label: consistency shows the experiment repeats, not that the "
            "signatures identify that fault; specificity against other faults is unmeasured.",
            "The windows are aligned on fault injection, so their baselines are fault-free by construction "
            "(except pass4); a detection-aligned baseline would give weaker contrasts.",
            "The 'insufficient' contrast rule and the pass4 declaration were written after an exploratory look "
            "at these same windows; they are not validated detectors.",
            "Counts are log lines: retries inflate them; distinct request_ids are reported to compensate.",
            "Completeness is relative to what Loki held; lines lost before ingestion cannot be seen.",
            "The scenario label in each window comes from the dataset and is never used by the rules.",
        ],
        "windows": windows,
    }
    result["cross_window"] = cross_window(windows)

    out_dir = new_output_dir(args.out_root.resolve())
    with (out_dir / "signatures.json").open("x", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=1, ensure_ascii=False)
        f.write("\n")
    write_summary(out_dir / "summary.md", result)
    print(out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
