from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, ConfigDict, model_validator

MIN_WINDOW_S = 60
MAX_WINDOW_S = 3600


class Strict(BaseModel):
    """Unknown fields are rejected and instances are immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)


def utcnow() -> datetime:
    return datetime.now(UTC)


class TimeWindow(Strict):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check(self) -> TimeWindow:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware (e.g. '2026-10-17T10:00:00Z')")
        duration = (self.end - self.start).total_seconds()
        if duration < MIN_WINDOW_S:
            raise ValueError(f"window must last at least {MIN_WINDOW_S}s")
        if duration > MAX_WINDOW_S:
            raise ValueError(f"window must not exceed {MAX_WINDOW_S}s")
        return self

    @property
    def duration_s(self) -> float:
        return (self.end - self.start).total_seconds()

    def baseline(self) -> TimeWindow:
        """A window of the same length that ends where this one starts."""
        return TimeWindow(start=self.start - timedelta(seconds=self.duration_s), end=self.start)
