from pydantic import Field

from sre_common.config import BaseServiceSettings


class Settings(BaseServiceSettings):
    service_name: str = "incident-simulator"
    otel_enabled: bool = False   # the control plane must not appear in the traces it perturbs

    # Allowlisted targets (compose service names on sre-net).  Nothing else is reachable.
    order_service_url: str = "http://order-service:8000"
    payment_service_url: str = "http://payment-service:8000"
    inventory_service_url: str = "http://inventory-service:8000"
    api_gateway_url: str = "http://api-gateway:8000"
    traffic_generator_url: str = "http://traffic-generator:8000"

    # The simulator's own API uses the same bearer token as the services' admin surface.
    simulator_token: str = Field(default="", description="Bearer token for /scenarios/*; falls back to INTERNAL_ADMIN_TOKEN.")
    reconcile_interval_s: float = 5.0
    clear_orphans_on_start: bool = True   # faults left behind by a previous simulator process are removed
    restore_on_shutdown: bool = True

    def targets(self) -> dict[str, str]:
        return {"order-service": self.order_service_url, "payment-service": self.payment_service_url,
                "inventory-service": self.inventory_service_url, "api-gateway": self.api_gateway_url,
                "traffic-generator": self.traffic_generator_url}

    @property
    def api_token(self) -> str:
        return self.simulator_token or self.internal_admin_token
