from sre_common.config import BaseServiceSettings


class Settings(BaseServiceSettings):
    service_name: str = "order-service"
    db_schema: str = "orders"
    db_user: str = "orders_svc"

    inventory_service_url: str = "http://inventory-service:8000"
    payment_service_url: str = "http://payment-service:8000"
    inventory_timeout_s: float = 3.0
    payment_timeout_s: float = 8.0     # the PSP may legitimately take a few seconds

    # Background jobs
    reconcile_interval_s: int = 30      # re-check PENDING_PAYMENT orders against payment-service
    reconcile_after_s: int = 20         # only orders older than this
    abandon_pending_after_s: int = 900  # give up (FAILED + release stock) after the reservation TTL
    fulfilment_interval_s: int = 60
    ship_after_s: int = 120             # CONFIRMED -> SHIPPED
    deliver_after_s: int = 300          # SHIPPED   -> DELIVERED
    gauges_interval_s: int = 15
