"""Synthetic Payment Service Provider (PSP).

Behaves like a real external card processor as seen from the platform:
variable latency (log-normal), occasional declines with realistic reasons,
rare timeouts and provider errors.  Each call is a child span
(``psp.authorize``) so traces show time spent in the "external" dependency.

The provider's *normal* characteristics come from settings.  The Incident
Simulator degrades the "external" dependency through the
``payment_provider_degraded`` fault, which installs runtime overrides
(``SyntheticProvider.overrides``) without touching the service code path.
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from opentelemetry import trace
from opentelemetry.trace import SpanKind
from pydantic import Field

from sre_common.faults import FaultDefinition, FaultParams, FaultRegistry, FaultSpec
from sre_common.metrics import business_counter, business_histogram

from .settings import Settings

tracer = trace.get_tracer("payment-service.provider")

PROVIDER_REQUESTS_TOTAL = business_counter(
    "payment_provider_requests_total", "Calls to the payment provider by outcome.", ("provider", "outcome"))
PROVIDER_REQUEST_DURATION = business_histogram(
    "payment_provider_request_duration_seconds", "Payment provider call latency.", ("provider",))

DECLINE_REASONS = [
    ("insufficient_funds", 0.45),
    ("card_declined", 0.25),
    ("fraud_suspected", 0.10),
    ("expired_card", 0.10),
    ("3ds_authentication_failed", 0.10),
]


@dataclass
class ProviderResult:
    outcome: str                 # approved | declined | timeout | error
    latency_ms: int
    provider_ref: str | None = None
    reason: str | None = None
    raw: dict | None = None


class ProviderTimeout(Exception):
    pass


class ProviderError(Exception):
    pass


class ProviderDegradedParams(FaultParams):
    """``payment_provider_degraded``: make the external PSP time out, error, slow down or decline."""

    mode: Literal["timeout", "error", "slow", "decline"] = "timeout"
    rate: float = Field(default=1.0, ge=0.0, le=1.0, description="Share of calls affected.")
    latency_median_ms: int = Field(default=2500, ge=1, le=10_000, description="mode=slow: new median latency.")


class SyntheticProvider:
    def __init__(self, settings: Settings, rng: random.Random | None = None) -> None:
        self.s = settings
        self.rng = rng or random.Random()
        self.overrides: dict[str, Any] = {}   # installed by the payment_provider_degraded fault

    def _cfg(self, name: str) -> Any:
        return self.overrides.get(name, getattr(self.s, f"provider_{name}"))

    # --- fault plumbing ---------------------------------------------------------------------
    def register_faults(self, faults: FaultRegistry) -> None:
        faults.register(FaultDefinition(
            "payment_provider_degraded", None, ProviderDegradedParams,
            "Degrade the external payment provider (timeouts, errors, latency or declines).",
            on_enable=self._fault_enable, on_disable=self._fault_disable))

    async def _fault_enable(self, spec: FaultSpec) -> None:
        mode, rate = spec.params.get("mode", "timeout"), float(spec.params.get("rate", 1.0))
        overrides: dict[str, Any] = {}
        if mode == "timeout":
            overrides["timeout_rate"] = rate
        elif mode == "error":
            overrides["error_rate"] = rate
        elif mode == "slow":
            overrides["latency_median_ms"] = float(spec.params.get("latency_median_ms", 2500))
        elif mode == "decline":
            for m in ("card", "paypal", "bank_transfer", "wallet"):
                overrides[f"decline_rate_{m}"] = rate
        if spec.params.get("seed") is not None:
            self.rng = random.Random(spec.params["seed"])
        self.overrides = overrides
        spec.state["overrides"] = dict(overrides)

    async def _fault_disable(self, spec: FaultSpec) -> None:
        self.overrides = {}

    # --- behaviour --------------------------------------------------------------------------
    def _decline_rate(self, method: str, amount: Decimal) -> float:
        base = {
            "card": self._cfg("decline_rate_card"),
            "paypal": self._cfg("decline_rate_paypal"),
            "bank_transfer": self._cfg("decline_rate_bank_transfer"),
            "wallet": self._cfg("decline_rate_wallet"),
        }.get(method, 0.03)
        if float(amount) > self.s.provider_high_amount_threshold:
            base += self.s.provider_high_amount_decline_boost
        return base

    def _latency_s(self) -> float:
        # log-normal around the median; clamp to something sane
        mu = self._cfg("latency_median_ms") / 1000
        val = self.rng.lognormvariate(0, self.s.provider_latency_sigma) * mu
        return min(max(val, 0.02), 5.0)

    async def authorize(self, *, amount: Decimal, currency: str, method: str, reference: str) -> ProviderResult:
        with tracer.start_as_current_span(
            "psp.authorize", kind=SpanKind.CLIENT,
            attributes={"peer.service": self.s.provider_name, "payment.method": method,
                        "payment.amount": float(amount), "payment.currency": currency},
        ) as span:
            start = time.perf_counter()
            roll = self.rng.random()
            timeout_rate, error_rate = self._cfg("timeout_rate"), self._cfg("error_rate")
            outcome = "error"  # overwritten below; kept if the coroutine is cancelled mid-flight
            try:
                if roll < timeout_rate:
                    await asyncio.sleep(self.s.provider_timeout_ms / 1000)
                    outcome = "timeout"
                    span.set_attribute("psp.outcome", outcome)
                    raise ProviderTimeout(f"{self.s.provider_name} did not answer within {self.s.provider_timeout_ms}ms")

                await asyncio.sleep(self._latency_s())
                if roll < timeout_rate + error_rate:
                    outcome = "error"
                    span.set_attribute("psp.outcome", outcome)
                    raise ProviderError(f"{self.s.provider_name} returned HTTP 502 (gateway error)")

                if self.rng.random() < self._decline_rate(method, amount):
                    reason = self.rng.choices([r for r, _ in DECLINE_REASONS], [w for _, w in DECLINE_REASONS])[0]
                    outcome = "declined"
                    span.set_attribute("psp.outcome", outcome)
                    span.set_attribute("psp.decline_reason", reason)
                    return ProviderResult(outcome, self._ms(start), reason=reason,
                                          raw={"code": "DECLINED", "reason": reason})

                outcome = "approved"
                ref = f"psp_{self.rng.getrandbits(48):012x}"
                span.set_attribute("psp.outcome", outcome)
                span.set_attribute("psp.reference", ref)
                return ProviderResult(outcome, self._ms(start), provider_ref=ref,
                                      raw={"code": "APPROVED", "auth_code": ref[-6:].upper()})
            finally:
                elapsed = time.perf_counter() - start
                PROVIDER_REQUESTS_TOTAL.labels(self.s.service_name, self.s.provider_name, outcome).inc()
                PROVIDER_REQUEST_DURATION.labels(self.s.service_name, self.s.provider_name).observe(elapsed)

    @staticmethod
    def _ms(start: float) -> int:
        return int((time.perf_counter() - start) * 1000)
