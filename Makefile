# Autonomous SRE - System Under Observation
# Every target delegates to docker compose: no local Python environment needed.
# Windows without GNU make: use `.\make.ps1 <target>` (same targets).

COMPOSE ?= docker compose
RPS ?= 6
DURATION ?= 300
SCENARIO ?= ramp-spike
# Incident simulator: `make sim-start SCENARIO=db_pool_exhaustion [SIM_DURATION=120] [SIM_PARAMS="delay_ms=500"]`
SIM_DURATION ?=
SIM_PARAMS ?=
SIMCTL = $(COMPOSE) exec -T incident-simulator python -m app.cli

.DEFAULT_GOAL := help
.PHONY: help up down restart build ps logs seed traffic traffic-bg traffic-stop test smoke-test \
        integration-test clean reset urls open secrets \
        sim-up sim-down sim-list sim-active sim-start sim-stop sim-stop-all

# Secrets docker-compose.yml requires (no default): generated when absent or empty, never printed.
REQUIRED_SECRETS = REDIS_PASSWORD GRAFANA_ADMIN_PASSWORD

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

secrets: ## Create .env if needed and generate the missing required secrets (values never printed)
	@test -f .env || cp .env.example .env
	@for k in $(REQUIRED_SECRETS); do \
	  if ! grep -Eq "^$$k=.+" .env; then \
	    v=$$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n'); \
	    grep -v "^$$k=" .env > .env.tmp; echo "$$k=$$v" >> .env.tmp; mv .env.tmp .env; \
	    echo "  generated $$k in .env"; \
	  fi; \
	done
	@# docker-socket-proxy needs the group of the Docker socket (Linux: the "docker" group; Docker Desktop: 0)
	@if [ "$$(uname -s)" = Linux ] && [ -S /var/run/docker.sock ]; then \
	  g=$$(stat -c %g /var/run/docker.sock); \
	  if ! grep -Eq "^DOCKER_SOCKET_GID=$$g$$" .env; then \
	    grep -v "^DOCKER_SOCKET_GID=" .env > .env.tmp; echo "DOCKER_SOCKET_GID=$$g" >> .env.tmp; mv .env.tmp .env; \
	    echo "  set DOCKER_SOCKET_GID=$$g (group of /var/run/docker.sock) in .env"; \
	  fi; \
	fi; chmod 600 .env 2>/dev/null || true

up: secrets ## Build and start the whole platform (services + observability)
	$(COMPOSE) up -d --build
	@$(MAKE) --no-print-directory urls

down: ## Stop everything (data volumes are kept)
	$(COMPOSE) --profile traffic --profile tools --profile simulator down --remove-orphans

restart: ## Restart the application services only
	$(COMPOSE) restart api-gateway order-service payment-service inventory-service

build: ## (Re)build the application images
	$(COMPOSE) build

ps: ## Show container status / health
	$(COMPOSE) ps

logs: ## Tail application logs (SERVICE=order-service to filter)
	$(COMPOSE) logs -f --tail=100 $(SERVICE)

seed: ## Load the deterministic synthetic dataset (SEED=42 by default; replaces existing data)
	$(COMPOSE) run --rm seeder

traffic: ## Run a traffic scenario in the foreground (RPS=6 DURATION=300 SCENARIO=ramp-spike)
	$(COMPOSE) run --rm --service-ports traffic python traffic_generator.py --rps $(RPS) --duration $(DURATION) --scenario $(SCENARIO)

traffic-bg: ## Start endless background traffic (daily profile)
	$(COMPOSE) --profile traffic up -d traffic

traffic-stop: ## Stop background traffic
	$(COMPOSE) --profile traffic stop traffic && $(COMPOSE) --profile traffic rm -f traffic

test: ## Unit tests (no running platform needed)
	$(COMPOSE) run --rm --no-deps tests pytest -q tests/unit

integration-test: ## Integration tests against the running platform
	$(COMPOSE) run --rm --no-deps tests pytest -q tests/integration

smoke-test: ## End-to-end smoke test: services, DB, events, metrics, logs, traces, dashboards
	$(COMPOSE) run --rm --no-deps tests pytest -q -p no:cacheprovider tests/smoke

# --- Incident simulator (Phase 2) -------------------------------------------------------------
# The services only expose their fault hooks when INTERNAL_ADMIN_ENABLED=true; sim-up flips the
# flag in .env and recreates them, sim-down restores a clean platform (flag false, no simulator).
sim-up: secrets ## Enable fault hooks (INTERNAL_ADMIN_ENABLED=true) and start the incident simulator
	@awk 'BEGIN{d=0} /^INTERNAL_ADMIN_ENABLED=/{print "INTERNAL_ADMIN_ENABLED=true"; d=1; next} {print} END{if(!d) print "INTERNAL_ADMIN_ENABLED=true"}' .env > .env.tmp && mv .env.tmp .env
	$(COMPOSE) --profile simulator up -d --build
	@echo ""
	@echo "  Incident simulator  http://localhost:8085/docs   (Authorization: Bearer <INTERNAL_ADMIN_TOKEN>)"
	@echo "  make sim-list | make sim-start SCENARIO=<id> | make sim-active | make sim-stop SCENARIO=<id>"
	@echo ""

sim-down: ## Restore every scenario, stop the simulator and disable the fault hooks again
	-$(SIMCTL) stop-all
	$(COMPOSE) --profile simulator stop incident-simulator
	$(COMPOSE) --profile simulator rm -f incident-simulator
	@awk '/^INTERNAL_ADMIN_ENABLED=/{print "INTERNAL_ADMIN_ENABLED=false"; next} {print}' .env > .env.tmp && mv .env.tmp .env
	$(COMPOSE) up -d

sim-list: ## List the incident scenarios
	$(SIMCTL) list

sim-active: ## Show active scenarios and what the targets really report
	$(SIMCTL) active

sim-start: ## Inject a scenario: SCENARIO=<id> [SIM_DURATION=<s>] [SIM_PARAMS="k=v k=v"]
	$(SIMCTL) start $(SCENARIO) $(if $(SIM_DURATION),--duration $(SIM_DURATION)) $(foreach kv,$(SIM_PARAMS),--param $(kv))

sim-stop: ## Stop / restore a scenario: SCENARIO=<id>
	$(SIMCTL) stop $(SCENARIO)

sim-stop-all: ## Stop / restore every active scenario
	$(SIMCTL) stop-all

clean: down ## Stop and delete all data volumes (fresh start)
	$(COMPOSE) --profile traffic --profile tools --profile simulator down -v --remove-orphans

reset: clean up seed ## Full reset: wipe, start, seed

urls: ## Print the useful URLs
	@echo ""
	@echo "  API Gateway   http://localhost:8080/docs"
	@echo "  Grafana       http://localhost:3000   (GRAFANA_ADMIN_USER / GRAFANA_ADMIN_PASSWORD of .env)"
	@echo "  Prometheus    http://localhost:9090"
	@echo "  Loki          http://localhost:3100"
	@echo "  Tempo         http://localhost:3200"
	@echo "  Simulator     http://localhost:8085/docs   (make sim-up)"
	@echo ""
