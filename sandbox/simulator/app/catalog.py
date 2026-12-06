"""The scenario catalogue: every incident the simulator can inject.

Scenarios are *code*, not configuration: they are reviewed, versioned, and
each one names its ground-truth root cause explicitly.  Add a scenario here
only if the fault it needs exists as an allowlisted primitive
(``sre_common.faults`` or a service-specific registration) - the catalogue is
validated against the primitives at start-up and by the unit tests.

Numbers below are tuned for the default sandbox timeouts:

    order-service  -> inventory-service   3 s   (retries: 2, POST with Idempotency-Key)
    order-service  -> payment-service     8 s
    api-gateway    -> inventory-service   5 s
    api-gateway    -> order-service      15 s
    db pool acquire timeout               5 s   (pool max 10 per service)
    PSP timeout                           3 s   (2 attempts)
"""

from __future__ import annotations

from .models import (
    Evaluation,
    FaultAction,
    GroundTruth,
    ParamSpec,
    RecoveryCriterion,
    Remediation,
    Restore,
    Scenario,
    Symptom,
)

SCENARIOS: list[Scenario] = [
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="db_pool_exhaustion",
        name="Database connection pool exhaustion (order-service)",
        description=(
            "Every connection of order-service's asyncpg pool (max 10) is checked out and kept busy by "
            "runaway sessions, as if a code path leaked connections.  New requests wait 5 s for a "
            "connection, then fail with 503 DATABASE_UNAVAILABLE.  Postgres itself is healthy."),
        target="order-service",
        injection_mechanism="order-service fault 'db_pool_exhaustion': holds pooled connections busy "
                            "(each runs SELECT pg_sleep in a loop) until the fault is disabled.",
        actions=[FaultAction(service="order-service", fault="db_pool_exhaustion", params={"held_connections": 10})],
        parameters={"held_connections": ParamSpec(description="Connections to hold (pool max is 10).",
                                                  default=10, minimum=1, maximum=10)},
        expected_symptoms=[
            Symptom(signal="metric", description="order-service pool fully in use",
                    query='db_pool_connections{service="order-service",state="in_use"} >= 10'),
            Symptom(signal="metric", description="pool acquire timeouts start counting",
                    query='rate(db_pool_acquire_timeouts_total{service="order-service"}[1m]) > 0'),
            Symptom(signal="metric", description="order-service 5xx ratio climbs (every DB-backed route)",
                    query='service:http_error_ratio:rate1m{service="order-service"} > 0.5'),
            Symptom(signal="metric", description="order-service latency ~5 s (acquire timeout) on all routes",
                    query='service:http_latency_p95:rate1m{service="order-service"} > 4'),
            Symptom(signal="health", description="order-service /ready reports postgres down; service_ready=0",
                    query='service_ready{service="order-service"} == 0'),
            Symptom(signal="log", description="db_pool_acquire_timeout errors with pool stats",
                    query='{service_name="order-service"} | json | event="db_pool_acquire_timeout"'),
            Symptom(signal="log", description="gateway reports order-service dependency failures",
                    query='{service_name="api-gateway"} | json | event="dependency_failed"'),
            Symptom(signal="metric", description="Postgres sees ~10 active order-service backends running pg_sleep",
                    query='pg_stat_activity_count{datname="ecommerce",state="active"}'),
            Symptom(signal="business", description="checkouts stop; orders per minute drops to zero",
                    query="business:orders_per_minute"),
            Symptom(signal="trace", description="order-service spans end with DATABASE_UNAVAILABLE after ~5 s, "
                                                "no child DB span", query='{resource.service.name="order-service" && status=error}'),
        ],
        ground_truth=GroundTruth(
            root_cause="database_connection_pool_exhaustion",
            category="database",
            component="order-service.db_pool",
            summary="order-service's own connection pool is exhausted by leaked/long-running sessions; "
                    "PostgreSQL has plenty of free connections and answers other services normally.",
            evidence=["db_pool_connections in_use == max only for order-service",
                      "db_pool_acquire_timeouts_total increasing",
                      "pg_settings_max_connections far from reached; payment/inventory DB latency normal",
                      "db_query_duration_seconds for order-service not elevated (queries never start)"]),
        acceptable_remediations=[
            Remediation(action="restart_service", target="order-service", note="drops the leaked sessions"),
            Remediation(action="terminate_backends", target="postgres", note="pg_terminate_backend on the stuck sessions"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="pool has idle connections again",
                              query='db_pool_connections{service="order-service",state="in_use"}', condition="< 8 for 60s"),
            RecoveryCriterion(signal="metric", description="no new acquire timeouts",
                              query='rate(db_pool_acquire_timeouts_total{service="order-service"}[1m])', condition="== 0 for 60s"),
            RecoveryCriterion(signal="health", description="order-service ready", query='service_ready{service="order-service"}',
                              condition="== 1"),
            RecoveryCriterion(signal="metric", description="error ratio back to baseline",
                              query='service:http_error_ratio:rate1m{service="order-service"}', condition="< 0.02 for 120s"),
        ],
        restore=Restore(method="disable_faults", description="Disable the fault: held connections are released within ~2 s."),
        evaluation=Evaluation(difficulty="medium", blast_radius=["order-service", "api-gateway"],
                              tags=["database", "saturation", "self-inflicted"], detection_hint_s=30,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="postgres", note="the DB is not the problem"),
                                  Remediation(action="restart_service", target="inventory-service")]),
        default_duration_s=300,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="db_slow_queries",
        name="Slow SQL on the product catalogue (inventory-service)",
        description=(
            "Catalogue queries (products.list / products.count / products.get) become slow on the database "
            "side: each one runs ~800 ms in Postgres.  Browsing degrades, checkouts are unaffected."),
        target="inventory-service -> postgres (products.*)",
        injection_mechanism="inventory-service fault 'db_slow_query': runs SELECT pg_sleep(0.8) on the same pooled "
                            "connection right before every products.* operation, so the slowness is real in "
                            "Postgres (slow-query log, pg_stat_activity, asyncpg span).",
        actions=[FaultAction(service="inventory-service", fault="db_slow_query",
                             params={"delay_ms": 800, "operation": "products.", "probability": 1.0})],
        parameters={"delay_ms": ParamSpec(description="Server-side delay per catalogue query.",
                                          default=800, minimum=100, maximum=5000)},
        expected_symptoms=[
            Symptom(signal="metric", description="inventory DB latency p95 jumps for products.* only",
                    query='histogram_quantile(0.95, sum by (operation, le) (rate(db_query_duration_seconds_bucket{service="inventory-service"}[1m])))'),
            Symptom(signal="metric", description="inventory-service p95 latency > 1.5 s on GET /products",
                    query='service_route:http_requests:rate1m{service="inventory-service",route="/products"}'),
            Symptom(signal="metric", description="gateway p95 up for catalogue routes, unchanged for orders",
                    query='service:http_latency_p95:rate1m{service="api-gateway"}'),
            Symptom(signal="metric", description="inventory pool in_use grows (connections held longer)",
                    query='db_pool_connections{service="inventory-service",state="in_use"}'),
            Symptom(signal="log", description="Postgres slow-query log lines (> 500 ms) from app=inventory-service",
                    query='{service_name="postgres"} |= "duration:" |= "inventory-service"'),
            Symptom(signal="metric", description="pg_stat_statements shows pg_sleep as the top statement by total time",
                    query='topk(3, rate(pg_stat_statements_seconds_total[5m]))'),
            Symptom(signal="trace", description="GET /products traces contain a ~800 ms SELECT (pg_sleep) span before the real query",
                    query='{resource.service.name="inventory-service" && span.db.system="postgresql" && duration > 500ms}'),
            Symptom(signal="business", description="checkout throughput unchanged (reservations are not affected)",
                    query="business:orders_per_minute"),
        ],
        ground_truth=GroundTruth(
            root_cause="slow_database_queries",
            category="database",
            component="inventory-service.catalogue_queries",
            summary="The catalogue SELECTs executed by inventory-service are slow inside PostgreSQL "
                    "(an expensive statement on the same session); nothing else is degraded.",
            evidence=["db_query_duration_seconds elevated only for operation=~'products.*' in inventory-service",
                      "Postgres slow-query log entries tagged app=inventory-service",
                      "inventory-service CPU and pool not saturated; reservations.* latency normal",
                      "no dependency errors anywhere"]),
        acceptable_remediations=[
            Remediation(action="restart_service", target="inventory-service", note="clears the faulty session behaviour"),
            Remediation(action="terminate_backends", target="postgres", note="kill the slow statements; they come back until the cause is fixed"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="products.* DB p95 back under 50 ms",
                              query='histogram_quantile(0.95, sum by (le) (rate(db_query_duration_seconds_bucket{service="inventory-service",operation=~"products.*"}[1m])))',
                              condition="< 0.05 for 60s"),
            RecoveryCriterion(signal="metric", description="inventory p95 < 300 ms",
                              query='service:http_latency_p95:rate1m{service="inventory-service"}', condition="< 0.3 for 60s"),
        ],
        restore=Restore(method="disable_faults", description="Disable the fault: the next query is fast again."),
        evaluation=Evaluation(difficulty="easy", blast_radius=["inventory-service", "api-gateway"],
                              tags=["database", "latency"], detection_hint_s=60,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="order-service"),
                                  Remediation(action="scale_out", target="inventory-service", note="every replica would be as slow")]),
        default_duration_s=300,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="payment_provider_outage",
        name="External payment provider outage (PSP timeouts)",
        description=(
            "The synthetic PSP stops answering: every authorisation times out after 3 s.  payment-service "
            "retries once, then marks payments FAILED (provider_timeout); order-service marks orders "
            "PAYMENT_FAILED and releases stock.  Nothing inside the platform is broken."),
        target="payment-service -> synthetic-psp (external)",
        injection_mechanism="payment-service fault 'payment_provider_degraded' (mode=timeout, rate=1.0): runtime "
                            "override of the synthetic provider's timeout rate.",
        actions=[FaultAction(service="payment-service", fault="payment_provider_degraded",
                             params={"mode": "timeout", "rate": 1.0, "seed": 7})],
        parameters={"rate": ParamSpec(description="Share of provider calls that time out.", default=1.0, minimum=0.1, maximum=1.0)},
        expected_symptoms=[
            Symptom(signal="metric", description="provider timeouts dominate",
                    query='sum by (outcome) (rate(payment_provider_requests_total[1m]))'),
            Symptom(signal="metric", description="provider call latency pinned at the 3 s timeout",
                    query='histogram_quantile(0.5, sum by (le) (rate(payment_provider_request_duration_seconds_bucket[1m])))'),
            Symptom(signal="business", description="payment success ratio collapses; PaymentSuccessRateLow fires after 5 min",
                    query="business:payment_success_ratio:rate5m"),
            Symptom(signal="business", description="payment_failures_total{reason='provider_timeout'} increases",
                    query='rate(payment_failures_total{reason="provider_timeout"}[1m])'),
            Symptom(signal="business", description="orders end PAYMENT_FAILED; revenue per minute -> 0",
                    query='sum by (status) (rate(orders_total[1m]))'),
            Symptom(signal="metric", description="checkout latency ~6 s (2 x 3 s) but HTTP status is still 201",
                    query='histogram_quantile(0.95, sum by (le) (rate(checkout_duration_seconds_bucket{outcome="payment_failed"}[1m])))'),
            Symptom(signal="metric", description="no 5xx anywhere; payment-service ready; DB fine",
                    query='service:http_error_ratio:rate1m'),
            Symptom(signal="log", description="payment_provider_timeout / payment_failed warnings",
                    query='{service_name="payment-service"} | json | event=~"payment_provider_timeout|payment_failed"'),
            Symptom(signal="trace", description="psp.authorize spans of 3 s with psp.outcome=timeout",
                    query='{name="psp.authorize" && span.psp.outcome="timeout"}'),
        ],
        ground_truth=GroundTruth(
            root_cause="payment_provider_unavailable",
            category="dependency",
            component="synthetic-psp",
            summary="The external payment provider is not answering.  payment-service, its database and "
                    "the rest of the platform are healthy; the failure is outside the platform.",
            evidence=["payment_provider_requests_total outcome=timeout at ~100%",
                      "psp.authorize spans take exactly the provider timeout",
                      "payment-service inbound latency high but error ratio ~0 and readiness OK",
                      "restarting payment-service does not change the provider outcome"]),
        acceptable_remediations=[
            Remediation(action="escalate_to_vendor", target="synthetic-psp", note="external cause; open a vendor incident"),
            Remediation(action="acknowledge_and_wait", target="synthetic-psp", note="orders are reconciled once the PSP recovers"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="business", description="payment success ratio back above 90%",
                              query="business:payment_success_ratio:rate5m", condition="> 0.9"),
            RecoveryCriterion(signal="metric", description="no provider timeouts",
                              query='rate(payment_provider_requests_total{outcome="timeout"}[1m])', condition="< 0.01 for 120s"),
        ],
        restore=Restore(method="disable_faults", description="Remove the provider override; the PSP answers normally again.",
                        reapply_on_restart=True),
        evaluation=Evaluation(difficulty="medium", blast_radius=["payment-service", "order-service", "api-gateway"],
                              tags=["dependency", "external", "business-impact"], detection_hint_s=120,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="payment-service", note="the provider is still down"),
                                  Remediation(action="restart_service", target="order-service"),
                                  Remediation(action="scale_out", target="payment-service")]),
        default_duration_s=600,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="inventory_latency",
        name="inventory-service request latency",
        description=(
            "inventory-service takes 3.5 s to answer every request.  Browsing becomes slow (gateway timeout is "
            "5 s), and stock reservations exceed order-service's 3 s timeout: checkouts fail with 503 after "
            "three attempts.  The database is fine."),
        target="inventory-service",
        injection_mechanism="inventory-service fault 'latency' (inbound hook): 3500 ms delay before handling "
                            "every request, inside the server span and the RED metrics.",
        actions=[FaultAction(service="inventory-service", fault="latency", params={"delay_ms": 3500, "probability": 1.0})],
        parameters={"delay_ms": ParamSpec(description="Added server-side delay.", default=3500, minimum=100, maximum=10000)},
        expected_symptoms=[
            Symptom(signal="metric", description="inventory-service server-side p95 ~3.5 s on every route",
                    query='service:http_latency_p95:rate1m{service="inventory-service"} > 3'),
            Symptom(signal="metric", description="order-service -> inventory-service timeouts and retries",
                    query='rate(http_client_errors_total{service="order-service",target="inventory-service",error_type="timeout"}[1m])'),
            Symptom(signal="metric", description="checkouts rejected (reason=timeout)",
                    query='rate(orders_rejected_total{reason="timeout"}[1m])'),
            Symptom(signal="metric", description="order-service POST /orders 5xx; gateway error ratio up",
                    query='service:http_error_ratio:rate1m{service=~"order-service|api-gateway"}'),
            Symptom(signal="metric", description="inventory DB latency unchanged (the delay is in the service)",
                    query='service:db_query_latency_p95:rate1m{service="inventory-service"}'),
            Symptom(signal="health", description="inventory /health still 200 but slow; order-service readiness shows "
                                                 "inventory-service down (2 s health timeout)",
                    query='service_dependency_up{service="order-service",dependency="inventory-service"} == 0'),
            Symptom(signal="log", description="upstream_timeout / checkout_rejected stage=reserve_stock in order-service",
                    query='{service_name="order-service"} | json | event=~"upstream_timeout|checkout_rejected"'),
            Symptom(signal="trace", description="inventory-service server spans of 3.5 s with no slow child span",
                    query='{resource.service.name="inventory-service" && kind=server && duration > 3s}'),
        ],
        ground_truth=GroundTruth(
            root_cause="inventory_service_latency",
            category="compute",
            component="inventory-service.request_handling",
            summary="inventory-service itself is slow to handle requests (in-process delay); its database and "
                    "the network are fine.  Callers time out and retry, amplifying load.",
            evidence=["inventory-service server-side latency high while its DB latency is normal",
                      "order-service client latency to inventory == inventory server latency (not a network gap)",
                      "no CPU saturation on inventory-service"]),
        acceptable_remediations=[
            Remediation(action="restart_service", target="inventory-service", note="clears the degraded process"),
            Remediation(action="rollback_deployment", target="inventory-service"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="inventory p95 < 300 ms",
                              query='service:http_latency_p95:rate1m{service="inventory-service"}', condition="< 0.3 for 60s"),
            RecoveryCriterion(signal="metric", description="no more client timeouts",
                              query='rate(http_client_errors_total{service="order-service",target="inventory-service"}[1m])',
                              condition="== 0 for 60s"),
        ],
        restore=Restore(method="disable_faults", description="Disable the fault; in-flight requests finish their delay."),
        evaluation=Evaluation(difficulty="easy", blast_radius=["inventory-service", "order-service", "api-gateway"],
                              tags=["latency", "cascading"], detection_hint_s=30,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="order-service"),
                                  Remediation(action="restart_service", target="postgres")]),
        default_duration_s=300,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="network_latency",
        name="Network latency on the order-service -> inventory-service path",
        description=(
            "Calls from order-service to inventory-service are delayed by 3.5 s on the wire, beyond the 3 s "
            "client timeout: reservations time out and are retried; checkouts fail with 503.  inventory-service "
            "never sees the requests, so its own metrics stay perfectly normal - the discriminating signal "
            "versus the inventory_latency scenario."),
        target="network: order-service -> inventory-service",
        injection_mechanism="order-service fault 'dependency_timeout' (outbound hook, target=inventory-service): "
                            "the call is delayed and the client deadline enforced across the delay, so the "
                            "request is never sent (black-holed path).",
        actions=[FaultAction(service="order-service", fault="dependency_timeout",
                             params={"target": "inventory-service", "delay_ms": 3500, "probability": 1.0})],
        parameters={"delay_ms": ParamSpec(description="Wire delay; > 3000 becomes a timeout.", default=3500, minimum=100, maximum=10000)},
        expected_symptoms=[
            Symptom(signal="metric", description="order-service client timeouts toward inventory-service",
                    query='rate(http_client_errors_total{service="order-service",target="inventory-service",error_type="timeout"}[1m])'),
            Symptom(signal="metric", description="order-service -> inventory client p95 at the 3 s timeout, retries increase",
                    query='service_target:http_client_latency_p95:rate1m{service="order-service",target="inventory-service"}'),
            Symptom(signal="metric", description="inventory-service server-side latency and request rate NORMAL (requests never arrive)",
                    query='service:http_latency_p95:rate1m{service="inventory-service"}'),
            Symptom(signal="metric", description="gateway -> inventory-service (catalogue) NORMAL: only the order path is affected",
                    query='service_target:http_client_latency_p95:rate1m{service="api-gateway",target="inventory-service"}'),
            Symptom(signal="metric", description="checkouts rejected with reason=timeout; POST /orders 503",
                    query='rate(orders_rejected_total{reason="timeout"}[1m])'),
            Symptom(signal="log", description="upstream_retry / upstream_timeout in order-service only",
                    query='{service_name="order-service"} | json | event=~"upstream_retry|upstream_timeout"'),
            Symptom(signal="trace", description="order-service POST /reservations client spans of 3 s with no matching inventory server span",
                    query='{resource.service.name="order-service" && span.http.request.method="POST" && duration > 2.9s}'),
        ],
        ground_truth=GroundTruth(
            root_cause="network_latency_between_services",
            category="network",
            component="network.order-service->inventory-service",
            summary="The network path from order-service to inventory-service is degraded (requests are black-holed); "
                    "both services are healthy.  Only calls on that path suffer.",
            evidence=["order-service client latency/timeouts to inventory-service while inventory-service server latency is normal",
                      "api-gateway -> inventory-service calls unaffected",
                      "no trace child span on inventory-service for the timed-out calls",
                      "restarting either service does not help"]),
        acceptable_remediations=[
            Remediation(action="escalate_network", target="sre-net", note="network path issue"),
            Remediation(action="raise_client_timeout", target="order-service", note="mitigation only"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="no client timeouts on the path",
                              query='rate(http_client_errors_total{service="order-service",target="inventory-service"}[1m])',
                              condition="== 0 for 60s"),
            RecoveryCriterion(signal="metric", description="client p95 to inventory < 300 ms",
                              query='service_target:http_client_latency_p95:rate1m{service="order-service",target="inventory-service"}',
                              condition="< 0.3 for 60s"),
        ],
        restore=Restore(method="disable_faults", description="Remove the outbound delay.", reapply_on_restart=True),
        evaluation=Evaluation(difficulty="hard", blast_radius=["order-service", "api-gateway"],
                              tags=["network", "discrimination"], detection_hint_s=30,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="inventory-service", note="it was never the problem"),
                                  Remediation(action="restart_service", target="order-service", note="the path stays degraded")]),
        default_duration_s=300,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="service_crash_loop",
        name="payment-service crash loop",
        description=(
            "payment-service dies with a fatal error every 45 s; Docker restarts it each time (~10 s to come "
            "back).  While it is down, checkouts get 503 DEPENDENCY_UNAVAILABLE and orders are left "
            "PENDING_PAYMENT for the reconciler; the gateway's order summary fan-out fails too."),
        target="payment-service (process)",
        lifecycle="repeating",
        injection_mechanism="payment-service fault 'process_crash' (one-shot: the process exits with code 1 after a "
                            "250 ms grace period).  The simulator re-triggers it every 45 s while the scenario is active.",
        actions=[FaultAction(service="payment-service", fault="process_crash", params={"delay_ms": 250, "exit_code": 1},
                             repeat_every_s=45)],
        parameters={"delay_ms": ParamSpec(description="Grace before exiting.", default=250, minimum=0, maximum=5000)},
        expected_symptoms=[
            Symptom(signal="metric", description="container restarts accumulate; ContainerRestarting alert",
                    query='increase(container_restarts_total{container_name="payment-service"}[10m])'),
            Symptom(signal="metric", description="scrape target down during each restart",
                    query='up{job="payment-service"} == 0'),
            Symptom(signal="metric", description="service_start_time_seconds keeps jumping; process uptime resets",
                    query='changes(service_start_time_seconds{service="payment-service"}[10m])'),
            Symptom(signal="metric", description="order-service connection errors toward payment-service",
                    query='rate(http_client_errors_total{service="order-service",target="payment-service",error_type="connection_error"}[1m])'),
            Symptom(signal="business", description="orders stuck PENDING_PAYMENT; checkouts 503",
                    query='orders_pending_payment'),
            Symptom(signal="health", description="order-service readiness lists payment-service down (non-critical); gateway too",
                    query='service_dependency_up{dependency="payment-service"} == 0'),
            Symptom(signal="log", description="fatal_error (CRITICAL) followed by service_starting in payment-service",
                    query='{service_name="payment-service"} | json | event=~"fatal_error|service_starting"'),
            Symptom(signal="log", description="checkout_payment_unavailable / dependency_failed in order-service and gateway",
                    query='{service_name=~"order-service|api-gateway"} | json | event=~"checkout_payment_unavailable|dependency_failed"'),
            Symptom(signal="trace", description="traces for POST /orders end at order-service with connection errors to payment-service",
                    query='{resource.service.name="order-service" && status=error}'),
        ],
        ground_truth=GroundTruth(
            root_cause="service_process_crash_loop",
            category="process",
            component="payment-service.process",
            summary="The payment-service process keeps crashing (fatal error, exit code 1) and is restarted by "
                    "Docker; every restart causes a short outage.  Its dependencies are healthy.",
            evidence=["container_restarts_total for payment-service increasing",
                      "fatal_error log line right before each restart; no graceful service_stopping",
                      "up{job=payment-service} flapping; other targets stable"]),
        acceptable_remediations=[
            Remediation(action="rollback_deployment", target="payment-service", note="the process is faulty"),
            Remediation(action="stop_crash_loop", target="payment-service", note="in the sandbox: stop the scenario"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="no restarts for 3 minutes",
                              query='increase(container_restarts_total{container_name="payment-service"}[3m])', condition="== 0"),
            RecoveryCriterion(signal="metric", description="target up continuously", query='up{job="payment-service"}', condition="== 1 for 180s"),
            RecoveryCriterion(signal="business", description="pending orders drain", query="orders_pending_payment", condition="< 5"),
        ],
        restore=Restore(method="self_healing", description="Stop re-triggering the crash; Docker's restart policy brings the "
                                                          "service back within ~10 s and the reconciler settles pending orders."),
        evaluation=Evaluation(difficulty="medium", blast_radius=["payment-service", "order-service", "api-gateway"],
                              tags=["process", "availability", "flapping"], detection_hint_s=90,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="payment-service", note="it restarts on its own and crashes again"),
                                  Remediation(action="restart_service", target="postgres")]),
        default_duration_s=300,
        max_duration_s=900,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="cpu_saturation",
        name="CPU saturation in order-service",
        description=(
            "Two busy threads inside order-service burn CPU and compete with the event loop for the GIL: every "
            "request handled by order-service slows down (p50 x3-x10), container CPU goes up, no errors."),
        target="order-service (process CPU)",
        injection_mechanism="order-service fault 'cpu_burn' (workers=2): daemon threads running a tight loop until disabled.",
        actions=[FaultAction(service="order-service", fault="cpu_burn", params={"workers": 2})],
        parameters={"workers": ParamSpec(description="Busy threads (each ~1 core).", default=2, minimum=1, maximum=4)},
        expected_symptoms=[
            Symptom(signal="metric", description="order-service container CPU utilisation high",
                    query='container_cpu_utilization_ratio{container_name="order-service"}'),
            Symptom(signal="metric", description="process CPU seconds rate ~ number of workers",
                    query='rate(process_cpu_seconds_total{job="order-service"}[1m])'),
            Symptom(signal="metric", description="order-service p50/p95 latency up on every route, no error increase",
                    query='service:http_latency_p50:rate1m{service="order-service"}'),
            Symptom(signal="metric", description="gateway latency up only for order/customer routes",
                    query='service_target:http_client_latency_p95:rate1m{service="api-gateway",target="order-service"}'),
            Symptom(signal="metric", description="DB query latency slightly up (event-loop starvation), pool not exhausted",
                    query='service:db_query_latency_p95:rate1m{service="order-service"}'),
            Symptom(signal="business", description="checkout duration p95 up; orders still confirmed",
                    query='histogram_quantile(0.95, sum by (le) (rate(checkout_duration_seconds_bucket[1m])))'),
            Symptom(signal="log", description="access logs show slow requests on every order-service route, no errors",
                    query='{service_name="order-service"} | json | event="http_request" | duration_ms > 500'),
            Symptom(signal="trace", description="order-service spans uniformly slower, gaps between child spans",
                    query='{resource.service.name="order-service" && kind=server && duration > 500ms}'),
        ],
        ground_truth=GroundTruth(
            root_cause="cpu_saturation",
            category="compute",
            component="order-service.process",
            summary="order-service's process is CPU-bound (runaway background work); latency rises across the board "
                    "while dependencies and the database are healthy.",
            evidence=["container_cpu_utilization_ratio high for order-service only",
                      "latency up on all order-service routes including those without dependencies (GET /customers)",
                      "no timeouts / errors / pool saturation"]),
        acceptable_remediations=[
            Remediation(action="restart_service", target="order-service", note="kills the runaway threads"),
            Remediation(action="scale_out", target="order-service", note="mitigation"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="order-service CPU back to baseline",
                              query='container_cpu_utilization_ratio{container_name="order-service"}', condition="< 0.3 for 60s"),
            RecoveryCriterion(signal="metric", description="order-service p95 < 500 ms",
                              query='service:http_latency_p95:rate1m{service="order-service"}', condition="< 0.5 for 60s"),
        ],
        restore=Restore(method="disable_faults", description="Disable the fault: the threads stop within a few ms."),
        evaluation=Evaluation(difficulty="medium", blast_radius=["order-service", "api-gateway"],
                              tags=["compute", "saturation"], detection_hint_s=60,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="postgres"),
                                  Remediation(action="restart_service", target="inventory-service")]),
        default_duration_s=300,
    ),
    # ------------------------------------------------------------------------------------
    Scenario(
        scenario_id="traffic_spike",
        name="Traffic spike (4x)",
        description=(
            "The synthetic user population quadruples for the duration of the scenario.  Request rate, latency "
            "and resource usage climb on every service; with the default 6 rps baseline the platform queues "
            "rather than fails.  Nothing is broken - the load is real."),
        target="platform edge (api-gateway) via the traffic generator",
        injection_mechanism="traffic-generator control API (PUT /control/load): multiplier applied on top of the "
                            "scenario shape, concurrency cap raised; the generator resets itself when the "
                            "scenario duration elapses (duration_s is set from the scenario TTL).",
        actions=[FaultAction(service="traffic-generator", fault="load",
                             params={"multiplier": 4.0, "max_concurrency": 200})],
        parameters={"multiplier": ParamSpec(description="Load multiplier.", default=4.0, minimum=1.5, maximum=10.0)},
        expected_symptoms=[
            Symptom(signal="metric", description="request rate x4 on gateway and every service",
                    query="service:http_requests:rate1m"),
            Symptom(signal="metric", description="traffic generator target rps and multiplier",
                    query="traffic_target_rps"),
            Symptom(signal="metric", description="latency p95 up everywhere, roughly proportional",
                    query="service:http_latency_p95:rate1m"),
            Symptom(signal="metric", description="CPU up on all services and Postgres; pool utilisation up",
                    query="container_cpu_utilization_ratio"),
            Symptom(signal="metric", description="db pool utilisation higher on every service",
                    query="service:db_pool_utilization"),
            Symptom(signal="business", description="orders per minute x4; revenue up (a good problem)",
                    query="business:orders_per_minute"),
            Symptom(signal="log", description="log volume x4; no new error events",
                    query='sum by (service_name) (rate({service_name=~".+"}[1m]))'),
        ],
        ground_truth=GroundTruth(
            root_cause="traffic_spike",
            category="traffic",
            component="ingress.load",
            summary="Legitimate load increased ~4x; the platform is saturating proportionally.  No component is faulty.",
            evidence=["http_requests_total rate up uniformly across services and routes",
                      "latency increases are proportional, error ratio flat",
                      "resource usage up on every container, none pinned"]),
        acceptable_remediations=[
            Remediation(action="scale_out", target="api-gateway", note="and the services behind it"),
            Remediation(action="rate_limit", target="api-gateway", note="shed load at the edge"),
            Remediation(action="acknowledge_and_wait", target="platform", note="capacity is sufficient at 4x"),
        ],
        recovery_criteria=[
            RecoveryCriterion(signal="metric", description="request rate back to baseline",
                              query='sum(service:http_requests:rate1m{service="api-gateway"})', condition="< 2x baseline"),
            RecoveryCriterion(signal="metric", description="gateway p95 < 1 s",
                              query='service:http_latency_p95:rate1m{service="api-gateway"}', condition="< 1 for 60s"),
        ],
        restore=Restore(method="reset_load", description="DELETE /control/load on the traffic generator (multiplier back to 1)."),
        evaluation=Evaluation(difficulty="easy", blast_radius=["api-gateway", "order-service", "payment-service",
                                                               "inventory-service", "postgres"],
                              tags=["traffic", "capacity"], detection_hint_s=60,
                              ineffective_remediations=[
                                  Remediation(action="restart_service", target="order-service", note="drops in-flight work, load stays")]),
        preconditions=["the traffic generator must be running (make traffic-bg)"],
        default_duration_s=300,
    ),
]

CATALOG: dict[str, Scenario] = {s.scenario_id: s for s in SCENARIOS}
assert len(CATALOG) == len(SCENARIOS), "duplicate scenario_id"
