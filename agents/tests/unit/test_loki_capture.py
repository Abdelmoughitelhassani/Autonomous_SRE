"""Loki capture / replay: same inputs, deterministic outputs, tamper detection, no overwrite, no ground truth."""

from __future__ import annotations

import ast
import gzip
import json
from pathlib import Path

import pytest

from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_eval.capture import Capture, CaptureIntegrityError, ReplayTransport
from sre_eval.loki_sweep import capture_loki_window, loki_collector
from tests.loki_fakes import FakeLoki, adversarial_corpus
from tests.unit.test_loki_guard import LEAK
from tests.unit.test_loki_tools import CALLS, W

ROOT = Path(__file__).parents[2]


async def sweep(fake: FakeLoki | None = None) -> Capture:
    fake = fake or FakeLoki()
    return await capture_loki_window("http://loki:3100", W, source="synthetic", transport=fake.transport())


async def run_tools(transport) -> tuple[ToolContext, list]:
    client = LokiReadClient("http://loki:3100", transport=transport)
    ctx = ToolContext(window=W, ledger=EvidenceLedger(),
                      sources=ObservabilitySources(loki=LokiSource(client, loki_collector(client))))
    return ctx, [await tool.run(args, ctx) for tool, args in CALLS]


async def test_capture_covers_every_tool_call_and_replays_offline_identically():
    cap = await sweep()
    assert cap.meta.backend == "loki" and cap.meta.collector["max_entries"] == 200 and len(cap.interactions) > 20
    live_ctx, live = await run_tools(FakeLoki().transport())
    replay = ReplayTransport(cap)
    rep_ctx, rep = await run_tools(replay)
    assert replay.misses == [] and replay.hits > 0
    assert [o.content for o in rep] == [o.content for o in live]
    assert [(e.evidence_id, e.raw_sha256) for e in rep_ctx.ledger.all()] == \
        [(e.evidence_id, e.raw_sha256) for e in live_ctx.ledger.all()]


async def test_a_request_outside_the_capture_is_an_explicit_miss_never_invented_data():
    cap = await sweep()
    trimmed = cap.model_copy(update={"interactions": [i for i in cap.interactions if "trace_id" not in i.params.get(
        "query", "")]})
    replay = ReplayTransport(trimmed)
    ctx, outs = await run_tools(replay)
    trace_ev = ctx.ledger.get(outs[5].evidence_ids[0])
    assert trace_ev.status == "error" and trace_ev.samples == [] and replay.misses


async def test_save_is_deterministic_verified_on_load_and_never_overwrites(tmp_path):
    cap = await sweep()
    a, b = tmp_path / "a.json.gz", tmp_path / "b.json.gz"
    cap.save(a)
    cap.save(b)
    assert a.read_bytes() == b.read_bytes()                     # no gzip timestamp, same JSON
    with pytest.raises(FileExistsError):
        cap.save(a)
    before = a.read_bytes()
    assert a.read_bytes() == before
    again = Capture.load(a)
    assert again.meta.fingerprint == cap.fingerprint() == again.fingerprint()
    # two sweeps of the same data record the same interactions (ids and creation time apart)
    other = await sweep()
    assert other.fingerprint() == cap.fingerprint()


async def test_a_modified_capture_is_refused(tmp_path):
    cap = await sweep()
    p = tmp_path / "c.json.gz"
    cap.save(p)
    data = json.loads(gzip.decompress(p.read_bytes()))
    data["interactions"][0]["body"] = data["interactions"][0]["body"].replace('"1"', '"999"', 1) + " "
    tampered = tmp_path / "t.json.gz"
    tampered.write_bytes(gzip.compress(json.dumps(data).encode()))
    with pytest.raises(CaptureIntegrityError):
        Capture.load(tampered)
    assert Capture.load(tampered, verify=False).meta.fingerprint == cap.meta.fingerprint


async def test_replaying_a_hostile_capture_still_leaks_nothing():
    cap = await sweep(FakeLoki(adversarial_corpus(), hostile=True))
    ctx, outs = await run_tools(ReplayTransport(cap))
    for blob in [json.dumps(o.content).lower() for o in outs] + [r.decode().lower() for r in ctx.ledger.raw.values()]:
        for marker in LEAK:
            assert marker not in blob, marker


def test_existing_prometheus_captures_still_load_unchanged():
    # the historical datasets written before Loki captures existed (later datasets carry a fingerprint)
    caps = sorted(p for d in ("groq-2026-10-17", "retained-2026-10-17")
                  for p in (ROOT / "eval-data" / "datasets" / d).glob("windows/*/capture.json.gz"))
    if not (ROOT / "eval-data").is_dir():
        pytest.skip("eval-data not available (private, not in the repository nor in the image)")
    assert caps
    for p in caps:
        cap = Capture.load(p)
        assert cap.meta.backend == "prometheus" and cap.meta.fingerprint is None   # written before this step


def test_replay_and_capture_code_never_touch_the_ground_truth_or_the_simulator():
    files = [ROOT / "sre_eval" / "capture.py", ROOT / "sre_eval" / "loki_sweep.py",
             *sorted((ROOT / "sre_agents" / "tools" / "loki").glob("*.py"))]
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module} | \
                   {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not any(m and ("ground_truth" in m or "scoring" in m or "simulator" in m) for m in imported), path
    code = (ROOT / "sre_eval" / "loki_sweep.py").read_text(encoding="utf-8")
    assert "SIM_TOKEN" not in code and "/scenarios" not in code
