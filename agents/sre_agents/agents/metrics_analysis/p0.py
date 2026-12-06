"""Metrics v3.2-p0 (Phase 0, 2026-12-05): deterministic pieces of the experimental profile (no LLM).

The profile = the v3.2 harness, unchanged, plus the Phase 0 prerequisites only:
* P4 tools (``tools.prometheus.p0``): ``scan_anomalies_robust`` instead of ``scan_anomalies``, ``run_catalog_query``,
  ``compare_client_server``;
* P6: ``contracts.normalize`` as the spec's ``output_normalizer``.
No diagnostic knowledge and no strategy change (that is P1 / P2, measured later against this profile).
"""

from __future__ import annotations

from typing import Any

from ...tools.prometheus.p0 import CATALOG_TOOL, catalogue_index
from .v32 import denial_help


def denial_help_p0(tool: str, arguments: str, exc: Exception, first: bool) -> dict[str, Any]:
    """v3.2's help, plus the valid catalogue ids when ``run_catalog_query`` refused an id."""
    if tool == CATALOG_TOOL:
        out: dict[str, Any] = {"hint": "use a catalogue query id from the list below (and service for per-service "
                                       "queries)"}
        if first:
            out["catalogue_query_ids"] = catalogue_index()
        return out
    return denial_help(tool, arguments, exc, first)


# --- P6, Metrics-specific and LOSSLESS: an observation citing more evidence than its limit is SPLIT, not cut -------
OBS_EVIDENCE_LIMIT = 5          # contracts.findings.Observation.evidence_ids max_length
MAX_OBSERVATIONS = 25           # contracts.findings_v31 observations max_length


def _value_anchors(o: dict, ids: list[str], ledger) -> list[str] | None:
    """The evidence ids that carry the observation's own figures (same matching as the validator's value check).
    [] when the observation states no figure; None when a stated figure matches no cited series (left to the
    validator: nothing to anchor a split on)."""
    from ...workflow.validation import _matches     # the validator's own rule: one definition of "matches"
    inc, base = o.get("incident_value"), o.get("baseline_value")
    if inc is None and base is None:
        return []
    usable = {}
    for i in ids:
        ev = ledger.get(i, source="prometheus") if ledger is not None else None
        if ev is not None and ev.status == "ok":
            usable[i] = ev
    def first(value, baseline):
        return next((i for i, ev in usable.items() if _matches(value, [ev], baseline=baseline)), None)
    both = next((i for i, ev in usable.items()
                 if (inc is None or _matches(inc, [ev], baseline=False))
                 and (base is None or _matches(base, [ev], baseline=True))), None)
    if both is not None:
        return [both]
    a = first(inc, False) if inc is not None else None
    b = first(base, True) if base is not None else None
    if (inc is not None and a is None) or (base is not None and b is None):
        return None
    return list(dict.fromkeys(x for x in (a, b) if x is not None))


def split_observations(data: dict, ledger) -> tuple[dict, list[dict[str, Any]]]:
    """Split every observation whose (de-duplicated) evidence ids exceed the limit into several observations with the
    same statement and figures: each part cites the evidence carrying the figures (anchors) plus a share of the
    others, so NO evidence id is dropped and every part still passes the validator's value check."""
    obs = data.get("observations")
    if not isinstance(obs, list):
        return data, []
    import re
    nums = [int(m.group(2)) for o in obs if isinstance(o, dict)
            for m in [re.fullmatch(r"([a-z]{1,3})([0-9]{1,3})", str(o.get("id", "")))] if m]
    next_n = max(nums, default=0) + 1
    out, notes = [], []
    for idx, o in enumerate(obs):
        ids = o.get("evidence_ids") if isinstance(o, dict) else None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            out.append(o)
            continue
        ids = list(dict.fromkeys(ids))
        if len(ids) <= OBS_EVIDENCE_LIMIT:
            out.append(o)
            continue
        anchors = _value_anchors(o, ids, ledger)
        m = re.fullmatch(r"([a-z]{1,3})([0-9]{1,3})", str(o.get("id", "")))
        if anchors is None or m is None or len(anchors) >= OBS_EVIDENCE_LIMIT:
            out.append(o)                       # cannot split safely: the validator rejects it (structured)
            continue
        rest = [i for i in ids if i not in anchors]
        size = OBS_EVIDENCE_LIMIT - len(anchors)
        groups = [rest[k:k + size] for k in range(0, len(rest), size)]
        parts = []
        for g_i, g in enumerate(groups):
            pid = o["id"] if g_i == 0 else f"{m.group(1)}{next_n + g_i - 1}"
            parts.append({**o, "id": pid, "evidence_ids": [*anchors, *g]})
        if len(out) + len(parts) + (len(obs) - idx - 1) > MAX_OBSERVATIONS or next_n + len(parts) > 999:
            out.append(o)
            continue
        next_n += len(parts) - 1
        out.extend(parts)
        notes.append({"path": f"observations.{idx}", "action": "split_observation", "got": len(ids),
                      "into": [p["id"] for p in parts], "anchors": anchors})
    return ({**data, "observations": out} if notes else data), notes


def normalize_metrics(arguments: str, model, ctx=None) -> tuple[str, list[dict[str, Any]]]:
    """The v3.2-p0 ``output_normalizer``: lossless observation split (needs the run's evidence ledger), then the
    generic formal normalisation (``contracts.normalize``: evidence references are never truncated)."""
    import json

    from ...contracts.normalize import normalize_payload
    try:
        data = json.loads(arguments or "{}")
    except ValueError:
        return arguments, []
    if not isinstance(data, dict):
        return arguments, []
    notes: list[dict[str, Any]] = []
    ledger = getattr(ctx, "ledger", None)
    if "observations" in getattr(model, "model_fields", {}) and ledger is not None:
        data, notes = split_observations(data, ledger)
    data, more = normalize_payload(data, model)
    notes += more
    if not notes:
        return arguments, []
    return json.dumps(data, ensure_ascii=False), notes
