"""Deterministic, announced normalisation of FORMAL overruns in a model's structured output (Phase 0 / P6, 2026-12-05).

Why not provider-side strict decoding: ``openai_compat`` can send ``response_format: json_schema, strict`` (it does in
``LLM_FINAL_OUTPUT_MODE=json_schema``), but whether the campaign model honours ``strict`` on TOOL schemas with our
constraints (``maxItems``, ``maxLength``, ``pattern``) cannot be verified without a provider call, which Phase 0
forbids.  This module is the provider-independent alternative: the same contract, the same limits (nothing is
widened), applied by the harness BEFORE validation, every change announced to the model and recorded.

What it does - only formal, meaning-preserving-as-far-as-possible changes, driven by the model's own JSON schema:

* a list longer than its ``maxItems``  -> the first ``maxItems`` items are kept (the model's order = its ranking);
  the dropped items are listed in the note.  EXCEPT evidence references (``EVIDENCE_REF_KEYS``): an evidence id is a
  claim of support, and dropping one can remove the very series an observation's values come from (measured on the
  pilot replay, W10: the truncated observation then failed ``value_mismatch``).  Exact duplicates are removed
  (lossless); an overrun that remains is left to the validator (structured, bounded formal repair, as in v3.2) or
  to an agent-specific LOSSLESS step (Metrics v3.2-p0: ``agents.metrics_analysis.p0.split_observations``);
* a free-text string longer than ``maxLength`` -> cut at the last word boundary that fits, ending with "…";
  strings with a ``pattern``, an ``enum`` or a ``const`` (ids, codes, enumerations) are NEVER cut: an id cut short
  would point at something else;
* an unknown field in an object that forbids extra fields -> dropped (named in the note);
* a single string where a list of strings is expected -> wrapped in a list;
* a number sent as a numeric string -> parsed.

What it never does: invent a missing required field, change an enum value, touch a value within its limits, fix a
SEMANTIC error (contradictory fields, unknown evidence ids, a cause without detection...).  Those still reach the
validator and are rejected with structured errors, exactly as in v3.2.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from pydantic import BaseModel

ELLIPSIS = "…"
MAX_NOTES = 30
EVIDENCE_REF_KEYS = frozenset({"evidence_ids", "supporting_evidence", "contradicting_evidence"})


@lru_cache(maxsize=32)
def _schema(model: type[BaseModel]) -> dict[str, Any]:
    return model.model_json_schema()


def _resolve(sch: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    seen = 0
    while isinstance(sch, dict) and "$ref" in sch and seen < 20:
        sch = defs.get(sch["$ref"].rsplit("/", 1)[-1], {})
        seen += 1
    return sch


def _matches(value: Any, sch: dict[str, Any]) -> bool:
    t = sch.get("type")
    return ((t == "object" and isinstance(value, dict)) or (t == "array" and isinstance(value, list))
            or (t == "string" and isinstance(value, str)) or (t == "boolean" and isinstance(value, bool))
            or (t in ("number", "integer") and isinstance(value, (int, float)) and not isinstance(value, bool))
            or (t == "null" and value is None))


def _cut(text: str, limit: int) -> str:
    keep = text[: max(limit - 1, 0)]
    space = keep.rfind(" ")
    if space >= int(0.6 * len(keep)):
        keep = keep[:space].rstrip(" ,;:")
    return keep + ELLIPSIS


class _Walker:
    def __init__(self, defs: dict[str, Any], protected: frozenset[str]) -> None:
        self.defs = defs
        self.protected = protected
        self.notes: list[dict[str, Any]] = []

    def note(self, **kw: Any) -> None:
        if len(self.notes) < MAX_NOTES:
            self.notes.append(kw)

    def walk(self, value: Any, sch: dict[str, Any], path: str) -> Any:
        sch = _resolve(sch, self.defs)
        if not isinstance(sch, dict):
            return value
        branches = sch.get("anyOf") or sch.get("oneOf")
        if branches:
            if value is None:
                return value
            rb = [_resolve(b, self.defs) for b in branches]
            for b in rb:
                if _matches(value, b):
                    return self.walk(value, b, path)
            for b in rb:          # a scalar string where a list of strings is allowed
                if b.get("type") == "array" and isinstance(value, str):
                    return self.walk(value, b, path)
            for b in rb:          # a numeric string where a number is allowed
                if b.get("type") in ("number", "integer") and isinstance(value, str):
                    return self.walk(value, b, path)
            return value
        t = sch.get("type")
        if t == "object" and isinstance(value, dict):
            props = sch.get("properties", {})
            out = {}
            for k, v in value.items():
                if k not in props and sch.get("additionalProperties") is False:
                    self.note(path=path or "(root)", action="dropped_unknown_field", field=str(k)[:60])
                    continue
                out[k] = self.walk(v, props[k], f"{path}.{k}" if path else k) if k in props else v
            return out
        if t == "array":
            items = _resolve(sch.get("items", {}), self.defs)
            if isinstance(value, str) and items.get("type") == "string":
                self.note(path=path, action="wrapped_string_in_list")
                value = [value]
            if isinstance(value, list):
                limit = sch.get("maxItems")
                key = path.rsplit(".", 1)[-1]
                if key in self.protected and isinstance(limit, int) and len(value) > limit:
                    if all(isinstance(v, str) for v in value) and len(set(value)) < len(value):
                        dedup = list(dict.fromkeys(value))
                        self.note(path=path, action="removed_duplicate_references", got=len(value), kept=len(dedup))
                        value = dedup
                    return [self.walk(v, items, f"{path}.{i}") for i, v in enumerate(value)]   # never truncated
                if isinstance(limit, int) and len(value) > limit:
                    dropped = value[limit:]
                    shown = [d if isinstance(d, str) else (d.get("id") if isinstance(d, dict) else None)
                             for d in dropped]
                    self.note(path=path, action="truncated_list", limit=limit, got=len(value),
                              dropped=[s for s in shown if s is not None][:10] or len(dropped))
                    value = value[:limit]
                return [self.walk(v, items, f"{path}.{i}") for i, v in enumerate(value)]
            return value
        if t == "string" and isinstance(value, str):
            limit = sch.get("maxLength")
            protected = "pattern" in sch or "enum" in sch or "const" in sch or "format" in sch
            if isinstance(limit, int) and len(value) > limit and not protected:
                self.note(path=path, action="truncated_text", limit=limit, got=len(value))
                return _cut(value, limit)
            return value
        if t in ("number", "integer") and isinstance(value, str):
            try:
                num = float(value.strip())
            except ValueError:
                return value
            if t == "integer":
                if not num.is_integer():
                    return value
                num = int(num)
            self.note(path=path, action="parsed_numeric_string")
            return num
        return value


def normalize_payload(data: Any, model: type[BaseModel], protected: frozenset[str] = EVIDENCE_REF_KEYS
                      ) -> tuple[Any, list[dict[str, Any]]]:
    """(normalised copy, notes).  ``data`` is the decoded JSON; anything that is not an object is returned as is.
    Lists under a ``protected`` key are never truncated (exact duplicates are removed)."""
    if not isinstance(data, dict):
        return data, []
    sch = _schema(model)
    w = _Walker(sch.get("$defs", {}), protected)
    out = w.walk(data, sch, "")
    return out, w.notes


def normalize_json(arguments: str, model: type[BaseModel], ctx: Any = None) -> tuple[str, list[dict[str, Any]]]:
    """Same, on a JSON text (tool-call arguments).  Unparsable text is returned unchanged (the validator rejects it).
    ``ctx`` (the tool context) is accepted for the spec hook's signature and unused here."""
    try:
        data = json.loads(arguments or "{}")
    except ValueError:
        return arguments, []
    out, notes = normalize_payload(data, model)
    if not notes:
        return arguments, []
    return json.dumps(out, ensure_ascii=False), notes


def describe(notes: list[dict[str, Any]]) -> str:
    """One line for ``harness_adjustments``."""
    parts = []
    for n in notes[:6]:
        if n["action"] == "split_observation":
            parts.append(f"{n['path']}: split into {', '.join(n['into'])} (no evidence dropped)")
        elif n["action"] == "removed_duplicate_references":
            parts.append(f"{n['path']}: duplicate ids removed")
        elif n["action"] == "truncated_list":
            parts.append(f"{n['path']}: {n['got']}->{n['limit']} items")
        elif n["action"] == "truncated_text":
            parts.append(f"{n['path']}: text cut to {n['limit']} chars")
        elif n["action"] == "dropped_unknown_field":
            parts.append(f"{n['path']}: unknown field '{n['field']}' dropped")
        else:
            parts.append(f"{n['path']}: {n['action']}")
    more = f" (+{len(notes) - 6} more)" if len(notes) > 6 else ""
    return ("harness normalised formal overruns (announced, nothing widened): " + "; ".join(parts) + more)[:300]
