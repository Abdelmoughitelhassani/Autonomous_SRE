from sre_common.config import BaseServiceSettings


class Settings(BaseServiceSettings):
    service_name: str = "payment-service"
    db_schema: str = "payments"
    db_user: str = "payments_svc"

    # --- Synthetic payment provider (PSP) behaviour ---------------------------------
    # These are *normal* production-like characteristics.  They are env-driven so
    # that the Incident Simulator can later degrade the "external dependency"
    # (e.g. raise the timeout rate) without code changes.
    provider_name: str = "synthetic-psp"
    provider_latency_median_ms: float = 120.0
    provider_latency_sigma: float = 0.45          # log-normal spread (p99 ~ 4x median)
    provider_timeout_ms: int = 3000
    provider_timeout_rate: float = 0.004
    provider_error_rate: float = 0.003
    provider_decline_rate_card: float = 0.035
    provider_decline_rate_paypal: float = 0.02
    provider_decline_rate_bank_transfer: float = 0.01
    provider_decline_rate_wallet: float = 0.025
    provider_high_amount_threshold: float = 500.0
    provider_high_amount_decline_boost: float = 0.03
    provider_max_attempts: int = 2               # one retry on timeout / provider error
