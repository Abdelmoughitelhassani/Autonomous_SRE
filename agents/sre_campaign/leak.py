"""Ground-truth leak check of a campaign record - taxonomy-free (the pilot image ships this, not ``sre_eval``).

The markers are the scenario id and the root cause / component the MANIFEST names for the window being
investigated (mounted at run time, evaluator metadata), plus fixed simulator words.  Nothing here maps scenarios to
causes: no catalogue, no expectations, no ground-truth file.  ``sre_eval`` (evaluator side) delegates here, so there
is one definition of a leak.
"""

from __future__ import annotations

import json
from typing import Any

FIXED_MARKERS = ("incident-simulator", "fault_injection", "incident_scenario", "traffic_load_multiplier",
                 "ground_truth", "ground-truth", "injection_mechanism", "expected_symptoms",
                 "acceptable_remediations", "ineffective_remediations")


def leak_markers(scenario_id: str, ground_truth: dict) -> list[str]:
    """Strings that must never appear in anything sent to the LLM."""
    gt = ground_truth.get("ground_truth", ground_truth)
    markers = {scenario_id, gt.get("root_cause", ""), gt.get("component", ""), *FIXED_MARKERS}
    return sorted(m for m in markers if m and len(m) >= 6)


def leak_check(scenario_id: str, ground_truth: dict, transcript: list[dict[str, Any]],
               extra: list[str] | None = None) -> list[str]:
    """Every ground-truth marker found in what was sent to (or produced by) the LLM."""
    blob = json.dumps(transcript) + "".join(extra or [])
    return [m for m in leak_markers(scenario_id, ground_truth) if m in blob]
