"""Report persistence: one directory per investigation on the ``agent-data`` volume.

    <data_dir>/investigations/<id>/report.json
    <data_dir>/investigations/<id>/evidence/<evidence_id>.json   (filtered raw responses, any source)

Writes are atomic (temp file + rename).  Ids are validated before touching the filesystem.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .contracts.evidence import EVIDENCE_ID_RE
from .contracts.report import InvestigationReport

ID_RE = re.compile(r"^[0-9a-f]{32}$")
EVIDENCE_RE = EVIDENCE_ID_RE   # ev- (Prometheus), lg- (Loki), tr- (Tempo)


class ReportStore:
    def __init__(self, data_dir: str) -> None:
        self.root = Path(data_dir) / "investigations"
        self.root.mkdir(parents=True, exist_ok=True)

    def _dir(self, investigation_id: str) -> Path:
        if not ID_RE.fullmatch(investigation_id):
            raise ValueError("invalid investigation id")
        return self.root / investigation_id

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)

    def save(self, report: InvestigationReport) -> None:
        self._write(self._dir(report.investigation_id) / "report.json",
                    report.model_dump_json(indent=1).encode())

    def save_raw(self, investigation_id: str, evidence_id: str, raw: bytes) -> None:
        if not EVIDENCE_RE.fullmatch(evidence_id):
            raise ValueError("invalid evidence id")
        self._write(self._dir(investigation_id) / "evidence" / f"{evidence_id}.json", raw)

    def load(self, investigation_id: str) -> InvestigationReport | None:
        try:
            path = self._dir(investigation_id) / "report.json"
        except ValueError:
            return None
        if not path.is_file():
            return None
        return InvestigationReport.model_validate_json(path.read_bytes())

    def load_raw(self, investigation_id: str, evidence_id: str) -> bytes | None:
        if not EVIDENCE_RE.fullmatch(evidence_id):
            return None
        try:
            path = self._dir(investigation_id) / "evidence" / f"{evidence_id}.json"
        except ValueError:
            return None
        return path.read_bytes() if path.is_file() else None

    def ids(self) -> list[str]:
        return sorted((p.name for p in self.root.iterdir() if p.is_dir() and ID_RE.fullmatch(p.name)), reverse=True)
