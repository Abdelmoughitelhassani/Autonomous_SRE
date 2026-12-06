from sre_common.config import BaseServiceSettings


class Settings(BaseServiceSettings):
    service_name: str = "inventory-service"
    db_schema: str = "inventory"
    db_user: str = "inventory_svc"

    reservation_ttl_seconds: int = 900       # unpaid reservations expire after 15 min
    expiry_sweep_interval_s: int = 30
    low_stock_threshold: int = 10
    stock_gauge_interval_s: int = 30
    events_group: str = "inventory-service"
