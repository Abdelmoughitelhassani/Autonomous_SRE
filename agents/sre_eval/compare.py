"""Metrics v1 vs v2 on identical data.

Dataset layout (``eval-data/datasets/<name>/``)::

    windows/<window_id>/incident.json      what the agent receives (IncidentInput)
    windows/<window_id>/capture.json.gz    Prometheus interactions (telemetry only)
    windows/<window_id>/scenario.txt       evaluator-only: which scenario was injected
    windows/<window_id>/legacy/r_*.json    recorded increment-1 reports (Groq runs), if any
    results/<timestamp>/...                outputs of `compare`
"""

from __future__ import annotations

import json
import math
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from sre_agents.agents.metrics_analysis import PROFILES
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, ToolSpec, estimate_tokens
from sre_agents.tools.base import ToolContext, inline_schema
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_agents.tools.prometheus.tools import LLM_TOOLS, NoArgs

from .capture import Capture, ReplayTransport
from .ground_truth import expectation_for, load_ground_truth
from .legacy import import_report, ledger_from_report
from .trial import TranscriptReplayLLM, ledger_views, run_replay_trial

REPLAY_BUDGET = Budget(max_llm_calls=40, max_tool_calls=40, wall_clock_s=600, max_input_tokens=1_000_000,
                       max_output_tokens=200_000)


def load_window(wdir: Path) -> tuple[IncidentInput, Capture | None, str]:
    incident = IncidentInput.model_validate(json.loads((wdir / "incident.json").read_text(encoding="utf-8")))
    cap_path = wdir / "capture.json.gz"
    capture = Capture.load(cap_path) if cap_path.is_file() else None
    scenario = (wdir / "scenario.txt").read_text(encoding="utf-8").strip()
    return incident, capture, scenario


async def triage_surfaces(capture: Capture, incident: IncidentInput, exp) -> dict[str, Any]:
    """Does each profile's deterministic triage contain a discriminating deviation (before any LLM)?"""
    out = {}
    tools = [t().spec() for t in LLM_TOOLS] + [ToolSpec("submit_findings", "", inline_schema(MetricsAnalysisOutput))]
    for name, profile in PROFILES.items():
        tool = profile.triage_tool
        replay = ReplayTransport(capture)
        client = PrometheusReadClient("http://prometheus:9090", transport=replay)
        ledger = EvidenceLedger()
        ctx = ToolContext.for_prometheus(incident.effective_window(), ledger, client,
                                         PrometheusEvidenceCollector(client, **capture.meta.collector))
        res = await tool().run(NoArgs(), ctx)
        await client.aclose()
        queries, _, deviating = ledger_views(ledger, exp)
        disc = sorted({queries[e] for e in deviating if queries[e] in exp.discriminators})
        triage = profile.build_triage([ledger.get(e) for e in res.evidence_ids])
        win = incident.effective_window()
        user = profile.render(incident.model_dump(mode="json", exclude_none=True),
                              {"start": win.start.isoformat(), "end": win.end.isoformat()}, triage, 16, [])
        first = estimate_tokens([ChatMessage("system", profile.system_prompt), ChatMessage("user", user)], tools)
        out[name] = {"queries": len(res.evidence_ids), "discriminating_deviations": disc,
                     "anomalies_shown": len(triage.get("anomalies", [])), "first_request_tokens_est": first,
                     "misses": len(replay.misses)}
    return out


def fidelity(recorded: dict[str, Any], replayed: EvidenceLedger) -> dict[str, Any]:
    """Recorded evidence (what the model saw) vs the same evidence ids re-executed on the capture."""
    rec = ledger_from_report(recorded)
    same_ids = [e for e in rec.all() if replayed.get(e.evidence_id) is not None]
    series_total = series_close = 0
    for e in same_ids:
        r = replayed.get(e.evidence_id)
        by_labels = {json.dumps(s.labels, sort_keys=True): s for s in r.series}
        for s in e.series:
            series_total += 1
            t = by_labels.get(json.dumps(s.labels, sort_keys=True))
            if t is None:
                continue
            a, b = s.incident_mean, t.incident_mean
            if (a is None and b is None) or (a is not None and b is not None
                                             and math.isclose(a, b, rel_tol=0.05, abs_tol=1e-6)):
                series_close += 1
    return {"recorded_evidence": len(rec), "re_executed": len(same_ids), "series": series_total,
            "series_within_5pct": series_close,
            "share": round(series_close / series_total, 3) if series_total else None}


async def compare_dataset(ds: Path, data_dir: Path) -> dict[str, Any]:
    results: dict[str, Any] = {"generated_at": datetime.now().isoformat(timespec="seconds"), "windows": {},
                               "trials": [], "not_evaluable": []}
    for wdir in sorted((ds / "windows").iterdir()):
        incident, capture, scenario = load_window(wdir)
        gt = load_ground_truth(data_dir, scenario)
        exp = expectation_for(gt)
        w: dict[str, Any] = {"scenario": scenario, "window": incident.effective_window().model_dump(mode="json")}
        legacy_reports = sorted((wdir / "legacy").glob("r_*.json")) if (wdir / "legacy").is_dir() else []
        for rp in legacy_reports:
            results["trials"] += [r.model_dump(mode="json") for r in
                                  import_report(rp, window_id=wdir.name, scenario_id=scenario, ground_truth=gt, exp=exp)]
        if capture is None:
            results["not_evaluable"].append({"window": wdir.name, "reason": "no capture"})
            results["windows"][wdir.name] = w
            continue
        w["capture"] = {"id": capture.meta.capture_id, "source": capture.meta.source,
                        "interactions": len(capture.interactions), "notes": capture.meta.notes}
        w["triage"] = await triage_surfaces(capture, incident, exp)
        for profile in ("v1", "v2"):
            rec = await run_replay_trial(capture, incident, window_id=wdir.name, scenario_id=scenario,
                                         ground_truth=gt, exp=exp, profile=profile, note="offline heuristic (C0)")
            results["trials"].append(rec.model_dump(mode="json"))
        # replay fidelity: re-execute the recorded tool decisions of each complete legacy run (profile v1)
        fid = []
        for rp in legacy_reports:
            rep = json.loads(rp.read_text(encoding="utf-8"))
            for i, run in enumerate(rep.get("agent_runs", []), 1):
                if not run.get("transcript"):
                    continue
                replayed = EvidenceLedger()
                rec = await run_replay_trial(capture, incident, window_id=wdir.name, scenario_id=scenario,
                                             ground_truth=gt, exp=exp, profile="v1",
                                             llm=TranscriptReplayLLM(run["transcript"]), budget=REPLAY_BUDGET,
                                             note="fidelity: recorded tool decisions", ledger=replayed)
                fid.append({"report": rp.name, "attempt": i, **fidelity(rep, replayed),
                            "replay_misses": rec.replay.get("misses", 0), "leak_hits": rec.leak_hits})
        w["fidelity"] = fid
        results["windows"][wdir.name] = w
    results["summary"] = summarise(results["trials"])
    return results


def summarise(trials: list[dict[str, Any]]) -> dict[str, Any]:
    legacy = [t for t in trials if t["kind"] == "legacy_recorded"]
    replay = [t for t in trials if t["kind"] == "replay"]

    def verdict_table(profile: str) -> dict[str, int]:
        c: Counter = Counter()
        for t in legacy:
            if t["diagnosis"]["status"] is None:
                continue
            accepted = t["validation"][profile]["verdict"] != "invalid"
            c[f"{t['outcome']}:{'accepted' if accepted else 'rejected'}"] += 1
        return dict(sorted(c.items()))

    by_profile: dict[str, Counter] = {}
    for t in replay:
        if "fidelity" in t["config"].get("note", ""):
            continue
        by_profile.setdefault(t["config"]["profile"], Counter())[t["outcome"]] += 1
    return {
        "legacy_runs": len(legacy),
        "legacy_outcomes": dict(Counter(t["outcome"] for t in legacy)),
        "legacy_technical": dict(Counter(t["technical"] for t in legacy if t["technical"] != "none")),
        "legacy_validator_v1": verdict_table("v1"),
        "legacy_validator_v2": verdict_table("v2"),
        "offline_c0_outcomes": {k: dict(v) for k, v in by_profile.items()},
        "offline_c0_report_outcome": {p: dict(Counter(f"{t['outcome']}:{t['notes'][0].split(': ')[-1]}" for t in replay
                                                    if t["config"]["profile"] == p
                                                    and "fidelity" not in t["config"].get("note", "")))
                                      for p in ("v1", "v2")},
        "fidelity_note": "see windows.<id>.fidelity (recorded tool decisions re-executed on the capture)",
        "leak_hits": sorted({h for t in trials for h in t["leak_hits"]}),
    }
