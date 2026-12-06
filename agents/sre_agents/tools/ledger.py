"""The evidence ledger of one investigation: every record of every source, plus the filtered raw responses.

Ids are unique across sources (``ev-`` Prometheus, ``lg-`` Loki, ``tr-`` Tempo).  Consumers that understand
one source only (the Metrics validators) select it explicitly with ``of_source`` / ``get(..., source=...)``.

Provenance: which agent attempt obtained which record.  The orchestration wraps one agent attempt in
``with ledger.producing(agent, attempt):``; every record added (or served again from the ledger, see
``mark``) inside it is attributed to that attempt.  The producer is a ``ContextVar``, i.e. per asyncio task:
two agents running concurrently on the same ledger are attributed correctly.  Outside any ``producing`` block
nothing is attributed (evaluation sweeps, captures, direct tool tests): records and ids are unchanged.

Provenance never changes a record, its id or its raw data; it is attached to copies only when a report is
assembled (``with_provenance``).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from ..contracts.evidence import AnyEvidence, EvidenceProvenance, EvidenceSource

Producer = tuple[str, int]          # (agent name, attempt number >= 1)
_PRODUCER: ContextVar[Producer | None] = ContextVar("evidence_producer", default=None)


class EvidenceLedger:
    def __init__(self) -> None:
        self._items: dict[str, AnyEvidence] = {}
        self.raw: dict[str, bytes] = {}
        self._provenance: dict[str, list[Producer]] = {}

    # --- records ------------------------------------------------------------------------------------
    def add(self, ev: AnyEvidence, raw: bytes | None = None) -> AnyEvidence:
        existing = self._items.get(ev.evidence_id)
        if existing is not None and existing.status == "ok":
            self._attribute(ev.evidence_id)
            return existing
        if existing is not None:
            # The content changes (a failed query retried): the attempts that obtained the OLD record did not see
            # this one, so they must not be credited with it.
            self._provenance.pop(ev.evidence_id, None)
        self._items[ev.evidence_id] = ev
        if raw is not None:
            self.raw[ev.evidence_id] = raw
        self._attribute(ev.evidence_id)
        return ev

    def get(self, evidence_id: str, source: EvidenceSource | None = None) -> AnyEvidence | None:
        """The record, or None if unknown (or, when ``source`` is given, of another source)."""
        ev = self._items.get(evidence_id)
        if ev is None or (source is not None and ev.source != source):
            return None
        return ev

    def all(self) -> list[AnyEvidence]:
        return list(self._items.values())

    def of_source(self, source: EvidenceSource) -> list[AnyEvidence]:
        return [e for e in self._items.values() if e.source == source]

    def __contains__(self, evidence_id: str) -> bool:
        return evidence_id in self._items

    def __len__(self) -> int:
        return len(self._items)

    # --- provenance -----------------------------------------------------------------------------------
    @contextmanager
    def producing(self, agent: str, attempt: int) -> Iterator[None]:
        """Attribute every record obtained inside the block to ``(agent, attempt)``."""
        if attempt < 1:
            raise ValueError("attempt numbers start at 1")
        token = _PRODUCER.set((agent, attempt))
        try:
            yield
        finally:
            _PRODUCER.reset(token)

    def mark(self, evidence_ids: Iterable[str]) -> None:
        """Attribute records handed to the current producer without a new ``add`` (e.g. a Loki record served
        again from the ledger).  Unknown ids are ignored: provenance never creates a record."""
        for eid in evidence_ids:
            if eid in self._items:
                self._attribute(eid)

    def _attribute(self, evidence_id: str) -> None:
        producer = _PRODUCER.get()
        if producer is None:
            return
        seen = self._provenance.setdefault(evidence_id, [])
        if producer not in seen:
            seen.append(producer)

    def provenance_of(self, evidence_id: str) -> list[EvidenceProvenance]:
        return [EvidenceProvenance(agent=a, attempt=n) for a, n in self._provenance.get(evidence_id, [])]

    def ids_for(self, agent: str, attempt: int | None = None) -> list[str]:
        """Ids obtained by ``agent`` (in ``attempt`` if given), in the order they entered the ledger."""
        return [eid for eid in self._items
                if any(a == agent and (attempt is None or n == attempt) for a, n in self._provenance.get(eid, []))]

    def subset(self, evidence_ids: Iterable[str]) -> EvidenceLedger:
        """A new ledger holding only these records (raw data and provenance included); unknown ids are skipped."""
        out = EvidenceLedger()
        for eid in dict.fromkeys(evidence_ids):
            if eid in self._items:
                out._items[eid] = self._items[eid]
                if eid in self.raw:
                    out.raw[eid] = self.raw[eid]
                if eid in self._provenance:
                    out._provenance[eid] = list(self._provenance[eid])
        return out

    def with_provenance(self) -> list[AnyEvidence]:
        """Every record, with its provenance attached (copies: the stored records are not changed)."""
        return [ev.model_copy(update={"provenance": self.provenance_of(eid)}) if eid in self._provenance else ev
                for eid, ev in self._items.items()]
