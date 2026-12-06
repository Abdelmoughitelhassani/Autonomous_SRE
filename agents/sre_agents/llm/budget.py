"""Campaign-wide LLM spending guard: reserve before every request, settle on the provider's usage.

One persistent ledger (SQLite) per campaign, shared by every agent and every investigation of that campaign.

Guarantee (schema v2, after the 2026-12-03 audit)
-------------------------------------------------
``committed`` = settled amounts + the reservation of every request not settled yet (reserved, sending, uncertain,
orphaned).  A reservation is granted only if ``committed + reservation <= internal budget`` (atomically, across
tasks, threads and processes: ``BEGIN IMMEDIATE``), and the reservation is a GUARANTEED UPPER BOUND of what the
request can be billed - not an estimate:

* input  <= ``bound_input_tokens``: the UTF-8 size in bytes of the request body's messages, tools and schema, plus
  fixed framing allowances.  OpenAI tokenizers are byte-level BPE: a text token never encodes less than one byte,
  so a prompt never has more tokens than bytes (assumption A1, structural - not a statistic);
* output <= ``max_tokens`` sent as ``max_completion_tokens``, which bounds visible AND reasoning tokens (A2, API
  contract);
* price  <= the highest input-side rate of the model (cache writes included), the long-context rates as soon as the
  bound passes ``LONG_CONTEXT_TOKENS``, and ``max_tier_factor`` (2x: OpenAI Fast / priority) - so even a request
  served on a premium tier stays inside its reservation (A3).

Every settlement is <= its reservation under A1-A3, so no sequence of reservations, settlements, releases or
reconciliations can take ``committed`` above the internal budget.  If a provider ever bills more than the bound
(A1-A3 violated), the settlement is recorded as billed (never under-reported), flagged ``bound_violated`` and the
campaign is HALTED for good; the authorised cap (frozen in the ledger, >= the internal budget) is checked as a
second, separate limit with its own halt reason.

Lifecycle of one request
------------------------
``reserved`` (written BEFORE anything is sent) -> ``sending`` (written just before the request leaves) ->
``settled`` (provider usage) | ``released`` (certainly not billed: never sent, or an HTTP 4xx) | ``uncertain``
(timeout, transport error after sending, 5xx, malformed answer, cancellation: may have been billed).

Crash recovery: every guard instance registers a session (pid, host, process start time).  A ``reserved`` /
``sending`` row whose session is no longer alive is an ORPHAN (the process died between reservation and
settlement).  Orphans and uncertain rows stay counted at their full reservation and block EVERY new request until
an operator reconciles them (``resolve_uncertain`` with the billed figures or at the reservation;
``release_unsent`` only for an orphan that provably never reached the ``sending`` state).  Nothing is ever released
automatically.

Binding: the ledger freezes the campaign id, the manifest hash, the model, the budget, the authorised cap, the
exchange rate, the safety factor, the tier factor and the pricing fingerprint; reopening it with any other value is
refused, and a ledger of another schema (e.g. the v1 pilot ledger) is never written to (``read_ledger`` reads it).

The ledger holds model names, token counts, amounts, agent names, investigation ids and provider request ids -
never a key, a header or a prompt.  Amounts are integer micro-euros (no float drift).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .base import NOT_SENT, ChatMessage, LLMError, LLMProvider, LLMResponse, ToolChoice, ToolSpec, estimate_tokens

MICRO = 1_000_000                  # micro-euros per euro
SCHEMA_VERSION = 2
PREMIUM_TIER_FACTOR = 2.0          # OpenAI Fast / priority processing: 2x the standard rates
STANDARD_TIERS = frozenset({"default", "flex"})   # tiers billed at (or below) the priced standard rates
INPUT_RATE_KEYS = ("input_usd_per_mtok", "cache_write_usd_per_mtok", "cache_write_12h_usd_per_mtok")
DEFAULT_INPUT_SAFETY = 1.25        # the prompt ESTIMATE (chars / 3.5) is multiplied by this (planning, caps)
CHARS_PER_TOKEN = 3.5
# Upper bound of the prompt (A1): bytes of the request body + framing allowances (role markers, tool preamble,
# reply priming, implicit system text).  Deliberately generous: JSON keys, quotes and escapes are counted too.
REQUEST_OVERHEAD_TOKENS = 512
MESSAGE_OVERHEAD_TOKENS = 16
TOOL_OVERHEAD_TOKENS = 32
# Long-context pricing (OpenAI: above 272K input tokens per request, 2x input and 1.5x output).
LONG_CONTEXT_TOKENS = 272_000
LONG_CONTEXT_INPUT_FACTOR = 2.0
LONG_CONTEXT_OUTPUT_FACTOR = 1.5
OPEN_STATUSES = ("reserved", "sending")
BLOCKING_STATUSES = ("uncertain", "orphaned")


# --- errors (LLMError, not retryable: the runtime stops instead of retrying) -----------------------------------
class BudgetError(LLMError):
    def __init__(self, message: str, code: str) -> None:
        super().__init__(message, retryable=False, code=code)


class UnknownModelPricing(BudgetError):
    def __init__(self, model: str) -> None:
        super().__init__(f"no verified price for model {model!r}: refused", "budget_unknown_model")


class BudgetExhausted(BudgetError):
    def __init__(self, message: str) -> None:
        super().__init__(message, "budget_exhausted")


class InvestigationCapReached(BudgetError):
    def __init__(self, message: str) -> None:
        super().__init__(message, "budget_investigation_cap")


class CampaignHalted(BudgetError):
    def __init__(self, reason: str) -> None:
        super().__init__(f"campaign halted: {reason}", "budget_halted")


class BudgetBlocked(BudgetError):
    def __init__(self, n: int) -> None:
        super().__init__(f"{n} reservation(s) with an uncertain billing status (uncertain or orphaned by a crash): "
                         "no new request until an operator reconciles them", "budget_uncertain")


class BudgetConfigMismatch(ValueError):
    """The ledger was created for another campaign / manifest / budget / pricing / schema: refusing to reopen it."""


# --- pricing ------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class ModelPrice:
    model: str
    input_usd_per_mtok: float
    output_usd_per_mtok: float

    def __post_init__(self) -> None:
        if not self.model or self.input_usd_per_mtok <= 0 or self.output_usd_per_mtok <= 0:
            raise ValueError(f"invalid price for {self.model!r}: prices must be > 0")

    def micro_eur(self, input_tokens: int, output_tokens: int, eur_per_usd: float, tier_factor: float = 1.0,
                  long_context: bool = False) -> int:
        """Cost in micro-euros, rounded UP (USD per Mtok x tokens = micro-USD).  ``long_context``: apply the
        long-context rates when the input passes ``LONG_CONTEXT_TOKENS`` (the guard's charging rule; the
        planner's per-run worst cases stay at the short-context rates, as their runs never reach it)."""
        fin, fout = ((LONG_CONTEXT_INPUT_FACTOR, LONG_CONTEXT_OUTPUT_FACTOR)
                     if long_context and input_tokens > LONG_CONTEXT_TOKENS else (1.0, 1.0))
        micro_usd = (input_tokens * self.input_usd_per_mtok * fin + output_tokens * self.output_usd_per_mtok * fout)
        return math.ceil(micro_usd * tier_factor * eur_per_usd - 1e-9)


class PricingTable:
    """Verified prices of the models a campaign may use; anything else is refused."""

    def __init__(self, prices: list[ModelPrice]) -> None:
        self._prices = {p.model: p for p in prices}
        if len(self._prices) != len(prices):
            raise ValueError("duplicate model in the pricing table")

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> PricingTable:
        out = []
        for model, p in data["models"].items():
            if p.get("verified") is not True:
                raise ValueError(f"price of {model!r} is not marked verified: an operator must check it first")
            out.append(price_from_entry(model, p))
        return cls(out)

    def price(self, model: str) -> ModelPrice:
        p = self._prices.get(model)
        if p is None:
            raise UnknownModelPricing(model)
        return p

    def matches(self, requested: str, returned: str) -> bool:
        """The provider answered with the priced model (or a dated snapshot of it, e.g. ``x`` -> ``x-2025-04-14``)."""
        return returned == requested or returned.startswith(requested + "-")

    def fingerprint(self) -> str:
        data = sorted((p.model, p.input_usd_per_mtok, p.output_usd_per_mtok) for p in self._prices.values())
        return hashlib.sha256(json.dumps(data).encode()).hexdigest()


def price_from_entry(model: str, p: dict[str, Any]) -> ModelPrice:
    """A pricing-file entry -> the price the ledger charges (input = the highest input-side rate listed)."""
    return ModelPrice(model, max(float(p[k]) for k in INPUT_RATE_KEYS if p.get(k) is not None),
                      float(p["output_usd_per_mtok"]))


def bound_input_tokens(messages: list[ChatMessage], tools: list[ToolSpec],
                       response_schema: dict[str, Any] | None = None) -> int:
    """Guaranteed upper bound of the prompt tokens of a request (assumption A1, see the module docstring)."""
    body = {"messages": [m.as_openai() for m in messages], "tools": [t.as_openai() for t in tools],
            "response_format": response_schema}
    size = len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return (size + REQUEST_OVERHEAD_TOKENS + MESSAGE_OVERHEAD_TOKENS * len(messages)
            + TOOL_OVERHEAD_TOKENS * len(tools))


@dataclass(frozen=True)
class Reservation:
    id: str
    model: str
    reserved_micro_eur: int
    bound_input_tokens: int = 0
    max_output_tokens: int = 0


# --- process identity (crash detection) ---------------------------------------------------------------------
def _proc_start(pid: int) -> int | None:
    """Start time of a process (clock ticks since boot, Linux), to tell a live process from a reused pid."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    try:
        return int(raw[raw.rindex(")") + 2:].split()[19])
    except (ValueError, IndexError):
        return None


def _host() -> str:
    return os.uname().nodename


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def session_alive(pid: int | None, host: str | None, proc_start: int | None) -> bool:
    """Provably alive: same host, the pid exists and (where it can be read) started at the recorded time.  A
    session on another host cannot be verified: it is NOT considered alive (its open requests become orphans)."""
    if pid is None or host != _host() or not _pid_alive(pid):
        return False
    return proc_start is None or _proc_start(pid) == proc_start


# --- the ledger ---------------------------------------------------------------------------------------------
_SCHEMA = """
CREATE TABLE IF NOT EXISTS campaign (
    id INTEGER PRIMARY KEY CHECK (id = 1), campaign_id TEXT NOT NULL, schema_version INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL, model TEXT NOT NULL,
    budget_micro_eur INTEGER NOT NULL, cap_micro_eur INTEGER NOT NULL, eur_per_usd REAL NOT NULL,
    input_safety REAL NOT NULL, max_tier_factor REAL NOT NULL, pricing_fingerprint TEXT NOT NULL,
    created_at REAL NOT NULL, halted INTEGER NOT NULL DEFAULT 0, halted_reason TEXT);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, pid INTEGER NOT NULL, host TEXT NOT NULL, proc_start INTEGER, opened_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS reservations (
    id TEXT PRIMARY KEY, created_at REAL NOT NULL, session_id TEXT NOT NULL REFERENCES sessions(id),
    agent TEXT NOT NULL, investigation_id TEXT NOT NULL, model TEXT NOT NULL,
    est_input_tokens INTEGER NOT NULL, bound_input_tokens INTEGER NOT NULL, max_output_tokens INTEGER NOT NULL,
    expected_micro_eur INTEGER NOT NULL, reserved_micro_eur INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('reserved', 'sending', 'settled', 'released', 'uncertain', 'orphaned')),
    sent_at REAL, orphan_phase TEXT CHECK (orphan_phase IN ('not_sent', 'sent')),
    input_tokens INTEGER, output_tokens INTEGER, actual_micro_eur INTEGER, provider_reported_cost REAL,
    response_model TEXT, request_id TEXT, flags TEXT NOT NULL DEFAULT '', note TEXT, closed_at REAL);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, event TEXT NOT NULL, reservation_id TEXT,
    detail TEXT NOT NULL);
"""
_COMMITTED = ("SELECT COALESCE(SUM(CASE WHEN status = 'settled' THEN actual_micro_eur "
              "WHEN status IN ('reserved', 'sending', 'uncertain', 'orphaned') THEN reserved_micro_eur ELSE 0 END), 0) "
              "FROM reservations")
# Per-investigation allocation (planning cap, NOT the financial guarantee): settled amounts + the EXPECTED cost of
# the requests still open, so a cap computed from the runtime's token budgets keeps its historical meaning.
_INVESTIGATION_SPENT = ("SELECT COALESCE(SUM(CASE WHEN status = 'settled' THEN actual_micro_eur "
                        "WHEN status IN ('reserved', 'sending', 'uncertain', 'orphaned') THEN expected_micro_eur "
                        "ELSE 0 END), 0) FROM reservations WHERE investigation_id = ?")
_FROZEN = ("campaign_id", "schema_version", "manifest_sha256", "model", "budget_micro_eur", "cap_micro_eur",
           "eur_per_usd", "input_safety", "max_tier_factor", "pricing_fingerprint")


def _ledger_schema_version(conn: sqlite3.Connection) -> int | None:
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'campaign'").fetchone() is None:
        return None
    row = conn.execute("SELECT schema_version FROM campaign WHERE id = 1").fetchone()
    return None if row is None else int(row[0])


def read_ledger(path: str | Path) -> dict[str, Any]:
    """Read-only summary of ANY ledger (v1 pilot ledgers included): opened ``mode=ro``, nothing is written."""
    conn = sqlite3.connect(f"file:{Path(path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        camp = dict(conn.execute("SELECT * FROM campaign WHERE id = 1").fetchone())
        by_status = {r[0]: r[1] for r in conn.execute("SELECT status, COUNT(*) FROM reservations GROUP BY status")}
        committed = conn.execute(
            "SELECT COALESCE(SUM(CASE WHEN status = 'settled' THEN actual_micro_eur "
            "WHEN status NOT IN ('settled', 'released') THEN reserved_micro_eur ELSE 0 END), 0) FROM reservations"
        ).fetchone()[0]
        settled = conn.execute("SELECT COALESCE(SUM(actual_micro_eur), 0), COUNT(*) FROM reservations "
                               "WHERE status = 'settled'").fetchone()
        over = conn.execute("SELECT COUNT(*) FROM reservations WHERE flags LIKE '%over_reservation%' "
                            "OR flags LIKE '%bound_violated%'").fetchone()[0]
    finally:
        conn.close()
    return {"schema_version": camp.get("schema_version"), "campaign_id": camp.get("campaign_id"),
            "manifest_sha256": camp.get("manifest_sha256"), "budget_eur": camp["budget_micro_eur"] / MICRO,
            "committed_eur": committed / MICRO, "settled_eur": settled[0] / MICRO, "requests": by_status,
            "over_reservation_rows": over, "halted": bool(camp.get("halted")),
            "halted_reason": camp.get("halted_reason"), "read_only": True}


class CampaignBudget:
    """Persistent, process-safe spending guard of one campaign (see the module docstring)."""

    def __init__(self, path: str | Path, *, campaign_id: str, budget_eur: float, eur_per_usd: float,
                 pricing: PricingTable, input_safety: float = DEFAULT_INPUT_SAFETY, cap_eur: float | None = None,
                 manifest_sha256: str = "", model: str = "", max_tier_factor: float = PREMIUM_TIER_FACTOR,
                 min_reserve_share: float = 0.0, clock=time.time) -> None:
        if budget_eur <= 0 or eur_per_usd <= 0 or input_safety < 1.0:
            raise ValueError("budget and rate must be > 0, input_safety >= 1")
        cap = budget_eur if cap_eur is None else cap_eur
        if cap < budget_eur:
            raise ValueError("the authorised cap cannot be below the internal budget")
        # The safety reserve lies INSIDE the authorised cap: what the guard may ever admit (the internal budget) is at
        # most cap x (1 - share); the reserve only absorbs a provider billing above a guaranteed bound (A1-A4
        # violated), which is recorded as billed and halts the campaign.  Checked in micro-euros, never persisted.
        if not 0.0 <= min_reserve_share < 1.0:
            raise ValueError("min_reserve_share must be in [0, 1)")
        if round(budget_eur * MICRO) > math.floor(round(cap * MICRO) * (1 - min_reserve_share) + 1e-6):
            raise ValueError(f"the internal budget must leave >= {min_reserve_share:.0%} of the authorised cap as "
                             "a safety reserve inside the cap")
        if max_tier_factor < PREMIUM_TIER_FACTOR:
            raise ValueError(f"max_tier_factor must cover the premium tier ({PREMIUM_TIER_FACTOR}x)")
        if model:
            pricing.price(model)                        # the bound model must be priced
        self.path = Path(path)
        self.pricing = pricing
        self._clock = clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        want = (campaign_id, SCHEMA_VERSION, manifest_sha256, model, round(budget_eur * MICRO), round(cap * MICRO),
                eur_per_usd, input_safety, max_tier_factor, pricing.fingerprint())
        self.session_id = uuid.uuid4().hex
        conn = self._connect()
        try:
            version = _ledger_schema_version(conn)          # checked BEFORE anything is written to the file
            if version is not None and version != SCHEMA_VERSION:
                raise BudgetConfigMismatch(f"ledger schema v{version} is not v{SCHEMA_VERSION}: a historical ledger is "
                                           "never written to (read it with read_ledger); create a new campaign")
            conn.executescript(_SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(f"SELECT {', '.join(_FROZEN)} FROM campaign WHERE id = 1").fetchone()
            if row is None:
                conn.execute(f"INSERT INTO campaign ({', '.join(_FROZEN)}, created_at) VALUES "
                             f"({', '.join('?' * (len(_FROZEN) + 1))})", (*want, self._clock()))
                self._audit(conn, "campaign_created", None, dict(zip(_FROZEN, want, strict=True)))
            elif tuple(row) != want:
                diff = [k for k, a, b in zip(_FROZEN, row, want, strict=True) if a != b]
                conn.execute("ROLLBACK")
                raise BudgetConfigMismatch(f"this ledger was created with another {', '.join(diff)}: refusing to "
                                           "reuse it (create a new campaign instead)")
            conn.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                         (self.session_id, os.getpid(), _host(), _proc_start(os.getpid()),
                          self._clock()))
            self._audit(conn, "session_opened", None, {"session": self.session_id, "pid": os.getpid()})
            conn.execute("COMMIT")
        finally:
            conn.close()
        self.campaign_id = campaign_id
        self.model = model
        self._eur_per_usd = eur_per_usd
        self._input_safety = input_safety
        self._tier = max_tier_factor
        self._budget = want[4]
        self._cap = want[5]

    # --- connection ------------------------------------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """One write transaction, exclusive among every process using the ledger."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    def _audit(self, conn: sqlite3.Connection, event: str, reservation_id: str | None, detail: dict) -> None:
        conn.execute("INSERT INTO audit (at, event, reservation_id, detail) VALUES (?, ?, ?, ?)",
                     (self._clock(), event, reservation_id, json.dumps(detail, sort_keys=True)))

    def _halt(self, conn: sqlite3.Connection, reason: str) -> None:
        conn.execute("UPDATE campaign SET halted = 1, halted_reason = COALESCE(halted_reason, ?) WHERE id = 1",
                     (reason,))
        self._audit(conn, "campaign_halted", None, {"reason": reason})

    def _check_limits(self, db: sqlite3.Connection) -> None:
        """After any settlement: the internal budget and the authorised cap, each with its own halt reason."""
        committed = db.execute(_COMMITTED).fetchone()[0]
        if committed > self._cap:
            self._halt(db, f"AUTHORISED CAP EXCEEDED: {committed / MICRO:.6f} EUR > {self._cap / MICRO:.6f} EUR")
        elif committed > self._budget:
            self._halt(db, f"internal budget exceeded by a bound violation: {committed / MICRO:.6f} EUR")
        elif committed >= self._budget:
            self._halt(db, "budget fully committed")

    # --- crash detection -------------------------------------------------------------------------------------
    def _detect_orphans(self, db: sqlite3.Connection) -> int:
        """Open requests of dead sessions -> ``orphaned`` (kept at their reservation, blocking).  Never released."""
        found = 0
        rows = db.execute("SELECT r.id, r.status, r.session_id, s.pid, s.host, s.proc_start FROM reservations r "
                          "LEFT JOIN sessions s ON s.id = r.session_id WHERE r.status IN ('reserved', 'sending')"
                          ).fetchall()
        for rid, status, sid, pid, host, start in rows:
            if sid == self.session_id or session_alive(pid, host, start):
                continue
            phase = "not_sent" if status == "reserved" else "sent"
            cur = db.execute("UPDATE reservations SET status = 'orphaned', orphan_phase = ?, note = ? "
                             "WHERE id = ? AND status = ?",
                             (phase, f"process {pid}@{host} died while the request was {status}", rid, status))
            if cur.rowcount == 1:
                found += 1
                self._audit(db, "orphan_detected", rid, {"phase": phase, "was": status, "session": sid})
        return found

    def check_orphans(self) -> int:
        """Detect (and persist) orphaned requests now; returns how many were found."""
        with self._tx() as db:
            return self._detect_orphans(db)

    # --- estimates -------------------------------------------------------------------------------------------
    def estimate_input_tokens(self, messages: list[ChatMessage], tools: list[ToolSpec],
                              response_schema: dict[str, Any] | None = None) -> int:
        """ESTIMATE of the prompt (chars / 3.5 x safety): planning and the per-investigation cap only."""
        n = estimate_tokens(messages, tools)
        if response_schema is not None:
            n += int(len(json.dumps(response_schema, separators=(",", ":"))) / CHARS_PER_TOKEN)
        return math.ceil(n * self._input_safety)

    def reservation_micro_eur(self, model: str, bound_input: int, max_output: int) -> int:
        """The guaranteed worst case of one request (A1-A3): what the guard reserves."""
        return self.pricing.price(model).micro_eur(bound_input, max_output, self._eur_per_usd, self._tier,
                                                   long_context=True)

    def worst_case_micro_eur(self, model: str, input_tokens: int, output_tokens: int) -> int:
        return self.reservation_micro_eur(model, input_tokens, output_tokens)

    # --- lifecycle of one request ---------------------------------------------------------------------------------
    def reserve(self, *, agent: str, investigation_id: str, model: str, est_input_tokens: int,
                max_output_tokens: int, bound_input_tokens: int | None = None,
                investigation_cap_eur: float | None = None) -> Reservation:
        """Reserve the guaranteed worst case of one request, or refuse it before anything is sent.

        ``bound_input_tokens``: the request's guaranteed prompt bound (``bound_input_tokens()``); when a caller only
        has a token count, that count must itself be an upper bound."""
        price = self.pricing.price(model)                      # unknown model: refused before anything else
        if self.model and model != self.model:
            raise UnknownModelPricing(model)                   # the ledger is bound to one model
        if est_input_tokens < 0 or max_output_tokens <= 0:
            raise ValueError("token counts must be positive")
        bound = max(est_input_tokens, bound_input_tokens if bound_input_tokens is not None else est_input_tokens)
        amount = self.reservation_micro_eur(model, bound, max_output_tokens)
        expected = price.micro_eur(est_input_tokens, max_output_tokens, self._eur_per_usd)
        rid = uuid.uuid4().hex
        refusal: BudgetError | None = None
        with self._tx() as db:
            self._detect_orphans(db)                            # persisted even when the request is refused
            halted, reason = db.execute("SELECT halted, halted_reason FROM campaign WHERE id = 1").fetchone()
            blocking = db.execute("SELECT COUNT(*) FROM reservations WHERE status IN ('uncertain', 'orphaned')"
                                  ).fetchone()[0]
            committed = db.execute(_COMMITTED).fetchone()[0]
            limit = min(self._budget, self._cap)
            if halted:
                refusal = CampaignHalted(reason or "halted")
            elif blocking:
                refusal = BudgetBlocked(blocking)
            elif committed + amount > limit:
                self._halt(db, f"budget exhausted: {committed / MICRO:.6f} EUR committed, next request needs up "
                               f"to {amount / MICRO:.6f} EUR, budget {self._budget / MICRO:.6f} EUR")
                refusal = BudgetExhausted(
                    f"remaining budget {(self._budget - committed) / MICRO:.6f} EUR is below the guaranteed worst "
                    f"case of the next request ({amount / MICRO:.6f} EUR): campaign halted")
            elif investigation_cap_eur is not None:
                spent = db.execute(_INVESTIGATION_SPENT, (investigation_id,)).fetchone()[0]
                if spent + expected > round(investigation_cap_eur * MICRO):
                    refusal = InvestigationCapReached(
                        f"investigation {investigation_id}: {spent / MICRO:.6f} EUR committed + {expected / MICRO:.6f} "
                        f"EUR expected exceeds its cap of {investigation_cap_eur:.6f} EUR")
            if refusal is None:
                db.execute("INSERT INTO reservations (id, created_at, session_id, agent, investigation_id, model, "
                           "est_input_tokens, bound_input_tokens, max_output_tokens, expected_micro_eur, "
                           "reserved_micro_eur, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved')",
                           (rid, self._clock(), self.session_id, agent, investigation_id, model, est_input_tokens,
                            bound, max_output_tokens, expected, amount))
        if refusal is not None:                         # raised AFTER the commit: halts / orphans are persisted
            raise refusal
        return Reservation(rid, model, amount, bound, max_output_tokens)

    def mark_sending(self, r: Reservation) -> None:
        """Write-ahead: recorded (committed) just before the request leaves the process."""
        with self._tx() as db:
            cur = db.execute("UPDATE reservations SET status = 'sending', sent_at = ? WHERE id = ? AND "
                             "status = 'reserved'", (self._clock(), r.id))
            if cur.rowcount != 1:
                raise ValueError(f"reservation {r.id} is not reserved")

    def charge(self, r: Reservation, *, input_tokens: int, output_tokens: int, usage_reported: bool,
               response_model: str | None, service_tier: str | None = None) -> tuple[int, list[str]]:
        """The amount a completed request is charged, and its flags (pure: nothing is written)."""
        if not usage_reported:
            return r.reserved_micro_eur, ["usage_missing"]                   # never assume free
        flags: list[str] = []
        tier = 1.0
        if service_tier and service_tier not in STANDARD_TIERS:
            tier = PREMIUM_TIER_FACTOR
            flags.append(f"service_tier_{service_tier[:20]}")
        actual = self.pricing.price(r.model).micro_eur(input_tokens, output_tokens, self._eur_per_usd, tier,
                                                       long_context=True)
        if response_model and not self.pricing.matches(r.model, response_model):
            actual = max(actual, r.reserved_micro_eur)
            flags.append("model_mismatch")
        if actual > r.reserved_micro_eur:
            flags.append("bound_violated")
        return actual, flags

    def settle(self, r: Reservation, *, input_tokens: int, output_tokens: int, usage_reported: bool,
               response_model: str | None, request_id: str | None = None,
               provider_reported_cost: float | None = None, service_tier: str | None = None) -> int:
        """Close a completed request with the provider's usage; returns the amount charged (micro-euros)."""
        actual, flags = self.charge(r, input_tokens=input_tokens, output_tokens=output_tokens,
                                    usage_reported=usage_reported, response_model=response_model,
                                    service_tier=service_tier)
        with self._tx() as db:
            self._close(db, r.id, "settled", actual, flags, input_tokens if usage_reported else None,
                        output_tokens if usage_reported else None, response_model, request_id, provider_reported_cost,
                        expect=("sending", "reserved", "orphaned"))
            if "bound_violated" in flags:
                self._halt(db, f"request {r.id} cost {actual / MICRO:.6f} EUR, above its guaranteed bound of "
                               f"{r.reserved_micro_eur / MICRO:.6f} EUR (assumption A1-A3 violated)")
            if "model_mismatch" in flags:
                self._halt(db, f"the provider answered with an unpriced model {str(response_model)[:80]!r}")
            self._check_limits(db)
        return actual

    def release(self, r: Reservation, reason: str) -> None:
        """The request certainly cost nothing (never sent, or rejected with an HTTP 4xx)."""
        with self._tx() as db:
            self._close(db, r.id, "released", 0, [], None, None, None, None, None, note=reason[:200],
                        expect=("reserved", "sending", "orphaned"))

    def mark_uncertain(self, r: Reservation, reason: str) -> None:
        """The request may have been billed: keep it counted and block every new request until reconciled."""
        with self._tx() as db:
            db.execute("UPDATE reservations SET status = 'uncertain', note = ? WHERE id = ? AND "
                       "status IN ('reserved', 'sending', 'orphaned')", (reason[:200], r.id))
            self._audit(db, "reservation_uncertain", r.id, {"reason": reason[:200]})

    # --- operator reconciliation ---------------------------------------------------------------------------------
    def pending_reconciliation(self) -> list[dict[str, Any]]:
        """Every request that blocks the campaign (uncertain, orphaned), for the operator."""
        self.check_orphans()
        conn = self._connect()
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT id, created_at, sent_at, agent, investigation_id, model, status, orphan_phase, "
                                "bound_input_tokens, max_output_tokens, reserved_micro_eur, note FROM reservations "
                                "WHERE status IN ('uncertain', 'orphaned') ORDER BY created_at").fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def resolve_uncertain(self, reservation_id: str, *, operator: str, input_tokens: int | None,
                          output_tokens: int | None, note: str, premium_tier: bool = False) -> int:
        """Audited manual reconciliation of an uncertain or orphaned request (from the provider's usage records).

        ``input_tokens`` / ``output_tokens`` = None: the billed amount is unknown, the request is charged at its full
        reservation (its guaranteed worst case).  Figures above the reservation are recorded as given, flagged
        ``bound_violated`` and halt the campaign."""
        if not operator.strip() or not note.strip():
            raise ValueError("an operator name and a note are required")
        with self._tx() as db:
            row = db.execute("SELECT model, reserved_micro_eur, status FROM reservations WHERE id = ?",
                             (reservation_id,)).fetchone()
            if row is None or row[2] not in BLOCKING_STATUSES:
                raise ValueError("no uncertain or orphaned reservation with this id")
            model, reserved, status = row
            flags = ["reconciled"]
            if input_tokens is None or output_tokens is None:
                actual = reserved
                flags.append("charged_at_reservation")
            else:
                if input_tokens < 0 or output_tokens < 0:
                    raise ValueError("token counts must be >= 0")
                actual = self.pricing.price(model).micro_eur(input_tokens, output_tokens, self._eur_per_usd,
                                                             PREMIUM_TIER_FACTOR if premium_tier else 1.0,
                                                             long_context=True)
                if actual > reserved:
                    flags.append("bound_violated")
            self._close(db, reservation_id, "settled", actual, flags, input_tokens, output_tokens, None, None,
                        None, note=f"{operator.strip()[:60]}: {note.strip()[:140]}", expect=(status,))
            self._audit(db, "uncertain_resolved", reservation_id,
                        {"operator": operator.strip()[:60], "input_tokens": input_tokens, "was": status,
                         "output_tokens": output_tokens, "charged_micro_eur": actual, "premium_tier": premium_tier})
            if "bound_violated" in flags:
                self._halt(db, f"reconciled request {reservation_id} cost more than its guaranteed bound")
            self._check_limits(db)
        return actual

    def release_unsent(self, reservation_id: str, *, operator: str, note: str) -> None:
        """Audited release of an orphan that provably never left the process: its process died before writing
        ``sending`` (the write-ahead mark committed before every request).  Anything else needs ``resolve_uncertain``."""
        if not operator.strip() or not note.strip():
            raise ValueError("an operator name and a note are required")
        with self._tx() as db:
            row = db.execute("SELECT status, orphan_phase, sent_at FROM reservations WHERE id = ?",
                             (reservation_id,)).fetchone()
            if row is None or row[0] != "orphaned" or row[1] != "not_sent" or row[2] is not None:
                raise ValueError("only an orphan that never reached 'sending' can be released; reconcile the others "
                                 "with resolve_uncertain")
            self._close(db, reservation_id, "released", 0, ["reconciled_unsent"], None, None, None, None, None,
                        note=f"{operator.strip()[:60]}: {note.strip()[:140]}", expect=("orphaned",))
            self._audit(db, "orphan_released_unsent", reservation_id, {"operator": operator.strip()[:60]})

    def _close(self, db: sqlite3.Connection, rid: str, status: str, actual: int, flags: list[str],
               input_tokens: int | None, output_tokens: int | None, response_model: str | None,
               request_id: str | None, reported_cost: float | None, note: str | None = None,
               expect: tuple[str, ...] = ("reserved",)) -> None:
        cur = db.execute(
            "UPDATE reservations SET status = ?, actual_micro_eur = ?, flags = ?, input_tokens = ?, output_tokens = ?, "
            "response_model = ?, request_id = ?, provider_reported_cost = ?, note = COALESCE(?, note), closed_at = ? "
            f"WHERE id = ? AND status IN ({', '.join('?' * len(expect))})",
            (status, actual, ",".join(flags), input_tokens, output_tokens, (response_model or None) and
             response_model[:80], (request_id or None) and request_id[:128], reported_cost, note, self._clock(),
             rid, *expect))
        if cur.rowcount != 1:                         # already closed: never settled or released twice
            raise ValueError(f"reservation {rid} is not {' / '.join(expect)}")
        self._audit(db, f"reservation_{status}", rid, {"actual_micro_eur": actual, "flags": flags})

    # --- reporting ---------------------------------------------------------------------------------------------
    def remaining_micro_eur(self) -> int:
        conn = self._connect()
        try:
            return self._budget - conn.execute(_COMMITTED).fetchone()[0]
        finally:
            conn.close()

    def summary(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            halted, reason = conn.execute("SELECT halted, halted_reason FROM campaign WHERE id = 1").fetchone()
            committed = conn.execute(_COMMITTED).fetchone()[0]
            by_status = dict(conn.execute("SELECT status, COUNT(*) FROM reservations GROUP BY status").fetchall())
            settled = conn.execute("SELECT COALESCE(SUM(actual_micro_eur), 0), COALESCE(SUM(input_tokens), 0), "
                                   "COALESCE(SUM(output_tokens), 0) FROM reservations WHERE status = 'settled'"
                                   ).fetchone()
            violations = conn.execute("SELECT COUNT(*) FROM reservations WHERE flags LIKE '%bound_violated%'"
                                      ).fetchone()[0]
        finally:
            conn.close()
        return {"budget_eur": self._budget / MICRO, "cap_eur": self._cap / MICRO, "committed_eur": committed / MICRO,
                "settled_eur": settled[0] / MICRO, "remaining_eur": (self._budget - committed) / MICRO,
                "input_tokens": settled[1], "output_tokens": settled[2], "requests": by_status,
                "uncertain": by_status.get("uncertain", 0), "orphaned": by_status.get("orphaned", 0),
                "bound_violations": violations, "halted": bool(halted), "halted_reason": reason}

    def investigation_rows(self, investigation_id: str) -> list[dict[str, Any]]:
        conn = self._connect()
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT id, agent, model, status, est_input_tokens, bound_input_tokens, "
                                "max_output_tokens, expected_micro_eur, reserved_micro_eur, input_tokens, output_tokens, "
                                "actual_micro_eur, provider_reported_cost, response_model, request_id, flags, note "
                                "FROM reservations WHERE investigation_id = ? ORDER BY created_at",
                                (investigation_id,)).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def audit_log(self) -> list[dict[str, Any]]:
        conn = self._connect()
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()]
        finally:
            conn.close()

    @property
    def blocked(self) -> bool:
        """Halted, or a request with an uncertain billing status (uncertain / orphaned: crash detection runs here)."""
        self.check_orphans()
        s = self.summary()
        return s["halted"] or s["uncertain"] > 0 or s["orphaned"] > 0


# --- the provider wrapper ------------------------------------------------------------------------------------
class BudgetedLLM:
    """An ``LLMProvider`` whose every request is reserved, then settled, released or marked uncertain.

    One instance per (agent, investigation); every instance of a campaign shares the same ``CampaignBudget``."""

    def __init__(self, inner: LLMProvider, budget: CampaignBudget, *, agent: str, investigation_id: str,
                 investigation_cap_eur: float | None = None) -> None:
        budget.pricing.price(inner.model)                  # unknown model: refused when the campaign is built
        if budget.model and inner.model != budget.model:
            raise UnknownModelPricing(inner.model)
        self._inner = inner
        self._budget = budget
        self._agent = agent
        self._investigation = investigation_id
        self._cap = investigation_cap_eur
        self.name = inner.name
        self.model = inner.model
        throttle = getattr(inner, "throttle_delay", None)
        if throttle is not None:
            self.throttle_delay = throttle

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict[str, Any] | None = None) -> LLMResponse:
        r = self._budget.reserve(agent=self._agent, investigation_id=self._investigation, model=self.model,
                                 est_input_tokens=self._budget.estimate_input_tokens(messages, tools, response_schema),
                                 bound_input_tokens=bound_input_tokens(messages, tools, response_schema),
                                 max_output_tokens=max_tokens, investigation_cap_eur=self._cap)
        try:
            self._budget.mark_sending(r)                   # write-ahead: a crash after this point is "sent"
        except BaseException:
            self._budget.release(r, "not sent: the sending mark could not be written")
            raise
        try:
            resp = await self._inner.chat(messages, tools, tool_choice=tool_choice, max_tokens=max_tokens,
                                          timeout_s=timeout_s,
                                          **({"response_schema": response_schema} if response_schema else {}))
        except LLMError as exc:
            if exc.code == NOT_SENT or (exc.status_code is not None and 400 <= exc.status_code < 500):
                self._budget.release(r, f"not billed: {exc.code or exc.status_code}")
            else:
                self._budget.mark_uncertain(r, f"{type(exc).__name__}: status={exc.status_code} code={exc.code}")
            raise
        except BaseException as exc:                     # timeout of the runtime, cancellation, crash
            self._budget.mark_uncertain(r, f"interrupted: {type(exc).__name__}")
            raise
        self._budget.settle(r, input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens,
                            usage_reported=resp.usage.reported, response_model=resp.model,
                            request_id=resp.request_id, service_tier=resp.service_tier)
        return resp
