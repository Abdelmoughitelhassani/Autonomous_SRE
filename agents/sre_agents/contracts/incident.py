"""What an investigation receives.

There is deliberately no field for a scenario, a fault, a root cause or a
target: an incident is described only by what an on-call engineer would see
(alerts, a time window, a short human report).  ``extra="forbid"`` makes any
attempt to smuggle such a field in a validation error.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from pydantic import Field, model_validator

from ..topology import ServiceName
from .common import Strict, TimeWindow, utcnow

DEFAULT_LOOKBACK_S = 900


class AlertRef(Strict):
    alertname: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_:.-]+$")
    severity: str | None = Field(default=None, max_length=20, pattern=r"^[a-z]+$")
    service: ServiceName | None = None
    starts_at: datetime | None = None


class IncidentInput(Strict):
    title: str = Field(min_length=3, max_length=200)
    detected_at: datetime = Field(default_factory=utcnow)
    window: TimeWindow | None = Field(
        default=None, description=f"Defaults to the {DEFAULT_LOOKBACK_S // 60} minutes before detected_at.")
    alerts: list[AlertRef] = Field(default_factory=list, max_length=20)
    reported_symptoms: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _check(self) -> IncidentInput:
        if self.detected_at.tzinfo is None:
            raise ValueError("detected_at must be timezone-aware")
        for text in (self.title, self.reported_symptoms or ""):
            if any(ord(c) < 32 and c not in "\n\t" for c in text):
                raise ValueError("control characters are not allowed")
        return self

    def effective_window(self) -> TimeWindow:
        if self.window is not None:
            return self.window
        return TimeWindow(start=self.detected_at - timedelta(seconds=DEFAULT_LOOKBACK_S), end=self.detected_at)
