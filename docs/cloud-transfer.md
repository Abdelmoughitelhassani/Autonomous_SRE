# Transfer to a cloud host (cloud readiness phase B, updated 2026-11-28)

Target: Ubuntu 24.04 VM, Docker Engine + Compose plugin from Docker's apt repository (not the snap).
Security model: [cloud-security.md](cloud-security.md). Nothing below has been run against a cloud host.

## 1. What Git holds today

* One commit, `20bc024` (Phase 1). Phases 2 (incident simulator), 3 (agents), A/B (hardening) and the
  2026-11-28 finalisation (Docker isolation of the collector) are in the working tree, **never committed**.
* `git status --porcelain -uall` on 2026-11-28: **183 paths** = 23 tracked files modified + 160 untracked; all
  183 were staged (reversible) for review. The security fixes made afterwards (Redis URL redaction, log
  identity, collector split, proxy hardening) are **in the working tree only**: 8 staged files were edited
  again, 2 tracked files (`sre_common/config.py`, `sre_common/logging.py`) and 3 new files
  (`sre_common/redaction.py`, `tests/unit/test_redaction.py`, `observability/otel/collector-docker.yaml`) are
  not staged. The index therefore holds the version WITH the Redis leak: re-stage these paths by name before
  any commit (`git add <path>...`, never `git add .`).

| Group | Paths | Needed for |
|---|---|---|
| `agents/` (sre_agents, sre_eval, tests, scripts, docs, Dockerfile, compose.yaml, .env.example, requirements, pyproject, .gitignore, .dockerignore) | 137 | Metrics + Logs agents, evaluation harness, campaign drivers |
| `sandbox/simulator/` | 7 | incident simulator (catalogue, engine, API, CLI) |
| `observability/docker-socket-proxy/` (`proxy.py`, `Dockerfile`) | 2 | read-only Docker API for the metrics collector (R1/R2) |
| `observability/grafana/dashboards/incident-simulator.json` | 1 | simulator dashboard |
| `scripts/generate_cloud_env.py`, `scripts/verify_container_discovery.py` | 2 | cloud env generation, discovery check (R3) |
| `tests/unit/` (`test_faults`, `test_simulator_engine`, `test_compose_security`, `test_admin_tokens`, `test_generate_cloud_env`, `test_docker_socket_proxy`) + `tests/integration/test_simulator_scenarios.py` | 7 | Phase 2 tests, cloud-readiness checks |
| `docs/` (walkthrough, incident-simulator, cloud-security, cloud-transfer) | 4 | documentation |
| tracked files with uncommitted changes (compose, collector, Makefile, make.ps1, CI, README, docs, sre_common, payment, traffic, `.gitignore`, `.dockerignore`, `.env.example`, dashboards builder, Prometheus) | 23 | Phase 2 hooks, hardening, fluentd/proxy |

* Ignored on purpose (never in Git): `.env`, `agents/.env`, `agents/eval-data/` (captures, window labels,
  ground truth, LLM transcripts, results), caches. `.gitignore` also ignores `.env.*` / `*.env` (except
  `.env.example`), `secrets/`, keys (`*.pem`, `*.key`, `id_*`), any `eval-data/`, `log-captures/`,
  `window_labels.json` and transfer artefacts (`*.bundle`, `transfer/`, `autonomous-sre-*.tar*`).
* Leak scan of the 183 paths (2026-11-28): no real value of `.env` / `agents/.env` (Grafana, Redis,
  orchestrator token, LLM keys), no API-key / private-key pattern, no e-mail address, user name or
  `C:\Users\...` path, no binary, nothing over 1 MB. The DB passwords and `INTERNAL_ADMIN_TOKEN` of the PC's
  `.env` are still the public placeholders of `.env.example`: replace them on the cloud host (section 3).

## 2. Recommended strategy: local commit -> git bundle -> clone on the VM

No public remote is involved; the private evaluation data travels separately. **Not executed** (needs the
owner's go-ahead: it creates commits, a bundle and an archive).

```bash
# --- on the PC ---
git switch -c cloud-readiness            # never commit on main directly
git status --porcelain -uall             # expect the 183 paths of section 1, nothing else
git diff --cached --stat                 # if the audited paths were staged already (see below)
git commit                               # one or a few commits: phase 2, phase 3, hardening, finalisation
git bundle create transfer/autonomous-sre.bundle cloud-readiness
git bundle verify transfer/autonomous-sre.bundle
# private data, NOT in Git (captures, labels, ground truth, transcripts): archive + checksum
tar -C agents -czf transfer/autonomous-sre-eval-data.tar.gz eval-data
sha256sum transfer/* > transfer/SHA256SUMS
scp transfer/* user@SERVER:/tmp/

# --- on the VM ---
cd /tmp && sha256sum -c SHA256SUMS
git clone -b cloud-readiness /tmp/autonomous-sre.bundle /opt/autonomous-sre
tar -C /opt/autonomous-sre/agents -xzf /tmp/autonomous-sre-eval-data.tar.gz   # optional, see below
```

* Staging is reversible: `git restore --staged .` empties the index again without touching any file.
* `eval-data` is needed only by the tests that replay recorded reports/captures (`test_multisource_contracts`,
  `test_loki_capture`, `test_logs_eval`, `test_logs_dedup_persistence`, `test_logs_detection`); without it they
  are skipped, with it (mounted read-only) they run. It holds ground truth: keep it out of every image
  (enforced by both `.dockerignore`) and give it only to the evaluator.
* Without a commit (fallback): `git ls-files -co --exclude-standard > manifest.txt` then
  `tar -czf transfer/autonomous-sre-src.tar.gz -T manifest.txt` - same file set, no history.
* Volumes are **not** transferred: the cloud stack starts with fresh volumes (the local Tempo volume has
  corrupt blocks, see `agents/docs/tempo-recovery.md`). The local `otel-state` volume (former `filelog`
  checkpoints) is unused since 2026-11-28 and kept on the PC.

## 3. Environment of the cloud host

Generate both files ON THE VM, never copy the PC's:

```bash
cd /opt/autonomous-sre && python3 scripts/generate_cloud_env.py --out .
# -> .env and agents/.env, mode 0600, fresh 48-hex secrets, values never printed, never overwrites;
#    DOCKER_SOCKET_GID read from /var/run/docker.sock of the VM
```

### Sandbox (`.env`, read by docker-compose.yml)

| Variable | Status | Cloud value |
|---|---|---|
| `POSTGRES_PASSWORD`, `ORDERS_DB_PASSWORD`, `PAYMENTS_DB_PASSWORD`, `INVENTORY_DB_PASSWORD`, `READONLY_DB_PASSWORD` | required (roles are created on the first start of an empty volume) | generated |
| `REDIS_PASSWORD` | required (compose fails without it) | generated |
| `GRAFANA_ADMIN_PASSWORD` | required (compose / container refuse empty or default) | generated |
| `INTERNAL_ADMIN_TOKEN` | required for the simulator / fault hooks | generated |
| `INTERNAL_ADMIN_ENABLED` | `false`; `make sim-up` sets `true` | `false` |
| `DOCKER_SOCKET_GID` | group of `/var/run/docker.sock`, given to docker-socket-proxy (0 on Docker Desktop) | detected (`stat -c %g /var/run/docker.sock`) |
| `POSTGRES_DB`, `POSTGRES_USER`, `GRAFANA_ADMIN_USER` | non-secret | template |
| `TRAFFIC_RPS` | campaign baseline | `3` |
| `TRAFFIC_DURATION`, `TRAFFIC_SCENARIO`, `TRAFFIC_MAX_CONCURRENCY`, `SEED*`, `LOG_LEVEL`, `SERVICE_VERSION` | optional | template |
| `*_PORT` | host ports, all bound to 127.0.0.1 | template |

Fixed in the compose files (no variable): Prometheus (retention 7 d / 2 GB), Loki (7 d, OTLP ingest,
no auth: loopback only), Tempo, the collector (OTLP 4317/4318 and forward 24224 on 127.0.0.1, no Docker
access), docker-socket-proxy (internal network, no port). Retention values are unchanged.

### Agents (`agents/.env`, read by agents/compose.yaml)

| Variable | Status | Cloud value |
|---|---|---|
| `ORCHESTRATOR_API_TOKEN` | required for `/investigations` | generated |
| `LLM_PROVIDER` | `offline` (no key, no cost) | `offline` |
| `LLM_API_KEY`, `LLM_MODEL`, `LLM_BASE_URL` | only for a hosted LLM, added by hand with an explicit budget | empty |
| `LOGS_AGENT_ENABLED`, `LOKI_URL` | in the template since 2026-11-28: `false` / empty. The orchestrator runs the Logs agent only with `LOGS_AGENT_ENABLED=true` and `LOKI_URL=http://loki:3100` (the only accepted value) | `false` / empty until a logs campaign |
| `METRICS_PROFILE`, `AGENT_*`, `LOGS_*`, `PROM_*`, `MAX_CONCURRENT_INVESTIGATIONS` | budgets / limits | template |

* Evaluator only: `SIM_TOKEN` is given on the command line (`SIM_TOKEN=... docker compose -f agents/compose.yaml
  --profile eval run ...`), never stored in `agents/.env`.
* The PC's `agents/.env` also holds an `OPENAI_API_KEY` used by hand for past evaluations, and its
  `LLM_API_KEY` is a Groq key: no code reads the first one; **neither must be copied**.

## 4. Order on the VM

1. `python3 scripts/generate_cloud_env.py --out .` (section 3), then `make up` -> every service healthy
   (`make secrets` only fills what is missing; on Linux it also aligns `DOCKER_SOCKET_GID`).
2. `make seed`; `docker compose -f agents/compose.yaml up -d --build`.
3. Checks (section 5): unit tests, `ss -tlnp` shows only `127.0.0.1` for Docker ports and `0.0.0.0:22` for
   SSH; from the PC, every port except 22 refused;
   `python3 scripts/verify_container_discovery.py --runs 1` (discovery consistency).
4. Access from the PC: SSH tunnel (cloud-security.md).

## 5. Rebuild, test and backup procedures (validated on the PC, 2026-11-28)

Rebuild (sequential, sized for a 2-core laptop; ~5 min with a warm cache):

```bash
for s in docker-socket-proxy db-migrate inventory-service payment-service order-service api-gateway \
         incident-simulator seeder traffic tests; do
  docker compose --profile simulator --profile traffic --profile tools build --quiet $s; done
docker compose -f agents/compose.yaml --profile '*' build --quiet agent-orchestrator agent-tests
docker compose --profile simulator up -d          # or `make up` / `make sim-up`; volumes are kept
docker compose -f agents/compose.yaml up -d agent-orchestrator
```

Tests (no LLM call, no fault scenario):

| Suite | Command |
|---|---|
| Sandbox unit (in the image) | `docker run --rm --network none autonomous-sre/tests:1.0.0 pytest -q tests/unit` |
| Sandbox unit incl. agents-dependent checks | same, with the checkout mounted: `-v "$PWD":/app/service:ro -w /app/service` |
| Agents unit (contracts, harness, permissions, guards, sre_eval offline) | `docker run --rm --network none autonomous-sre/agent-orchestrator-tests:0.1.0 pytest -q tests/unit` (add `-v "$PWD/agents/eval-data":/app/eval-data:ro` for the replay tests) |
| Integration + smoke (running stack) | `docker compose run --rm --no-deps tests pytest -q tests/integration tests/smoke --ignore=tests/integration/test_simulator_scenarios.py` |
| Simulator control plane only (no injection) | `... pytest -q tests/integration/test_simulator_scenarios.py -k "catalogue_and_safety or fault_hooks_only_with_token"` |
| Discovery (R3) | `python3 scripts/verify_container_discovery.py --runs 3 --allow-restarts` |

Waiting for an LLM budget decision (not run): `agents/tests/live` (`agent-live-tests`, profile `live`) and
every `sre_eval` campaign with a hosted provider. Fault scenarios
(`tests/integration/test_simulator_scenarios.py` other than the two above) inject real faults: run them
only on purpose.

Backup: section 2 (commit + bundle + separate eval-data archive), after the owner's go-ahead.

## 6. Finalisation results (PC, Docker Desktop 29.9.3 / WSL2, 2026-11-28)

| Check | Result |
|---|---|
| Rebuild, sequential | 0 failure. Correction: 11 images were actually rebuilt (10 sandbox images + agent-tests); `agent-orchestrator` was a full cache hit (image of 2026-11-26), not a rebuild - its content was checked equal to the sources instead (61/61 `sre_agents` files, CR-normalised hashes) |
| `hmac.compare_digest` in the running services | order, payment, inventory, api-gateway, simulator: present |
| Sandbox unit | 162 passed / 6 skipped (image), 168 passed (checkout mounted) |
| Agents unit, no LLM | 905 passed / 6 skipped (no eval-data), 911 passed (eval-data read-only) |
| Integration + smoke (traffic 3 rps, no fault) | 31 passed; simulator control plane 2 passed (9 injecting tests deselected) |
| Telemetry | Tempo traces, Loki logs from 12 services, Prometheus 13/13 targets up **with traffic-generator running** (12/13 when it is stopped: its target is static), container series for every container |
| Collector | uid 10001, only its config mounted, networks `sre-net` + `docker-api`, 0 error/warning |
| Proxy, live deny matrix (31 requests from a temporary container on `docker-api`) | list/inspect/one-shot stats/health 200; create/stop/exec/delete/archive PUT 405; archive/export/logs/top/name lookup/streamed stats/unfiltered events/info/version/_ping/images/volumes/networks/secrets/swarm/plugins/encoded or `..` path/`//`/`size`/Upgrade 403; chunked body 400 |
| Secrets through the proxy | 16 containers: direct inspect exposes 10 of the 11 secret values of `.env`/`agents/.env`; through the proxy 0, and no `Env`/`Labels`/`Mounts`/`Cmd`/`Args`/`Health`/`Binds` key |
| Discovery (R3) | 54/54 checks over 3 runs with restarts (cloud-security.md) |
| Published ports not on 127.0.0.1 | 0 |
| `make secrets` Linux branch (throw-away Alpine, fake socket gid 988 and real gid 0) | sets `DOCKER_SOCKET_GID`, idempotent, `.env` mode 600 |

Not verified here: a real Linux host (the CI change and the `make secrets` branch were only exercised in a
container), a Docker daemon restart, the GitHub workflow itself (not run).

## 7. Security fixes deployed (PC, 2026-11-28 13:21 UTC)

| Check | Result |
|---|---|
| Images | 10 rebuilt (docker-socket-proxy, db-migrate, inventory, payment, order, api-gateway, simulator, seeder, traffic, tests: base layers from cache, application layers rebuilt; `redaction.py` / `logging.py` / `config.py` / `proxy.py` in every image = working tree); agent images unchanged (agents code unchanged) |
| Redeployed | proxy, 4 services, simulator, db-migrate (one-shot), `otel-collector` (sre-net only), new `otel-collector-docker`; Prometheus restarted to load its config |
| Redis credentials in NEW logs | **PASS**: 0 occurrence of the 11 secret values in Loki (204 entries after the deploy) and `docker logs` (220 lines); `config_redis_url = redis://***@redis:6379/0`, `config_internal_admin_token = ***` (accepted by the agents' guard). OLD entries: 16 Redis-password occurrences remain in Loki until the 7-day retention (not deleted) |
| Proxy outage (13:25:22-13:26:36) | `otel-collector` restarted during the outage and ran normally; logs and traces kept flowing (59 lines / 40 traces in 30 s); `otel-collector-docker` restart-looped (7 restarts) and recovered by itself; 18 fresh container series after recovery |
| Collectors | 0 warning/error, 0 refused records, 0 export failure (Loki, Tempo, Prometheus exporter); proxy: 0 denied request (new filter allowlists compatible) |
| Prometheus | 13/14 targets up (`traffic-generator` down while stopped), new job `otel-collector-docker` up; container series keep the same label set and `instance="otel-collector:8889"` |
| Discovery | `verify_container_discovery.py --runs 1`: 11/11 |
| Tests | sandbox unit 210 passed + 6 skipped (image) / 216 passed (checkout); integration + smoke 31 passed; simulator control plane 2 passed (9 deselected); agents read-only tests against the real Loki: 4 passed (guard, start-up entries), 2 failed (`test_loki_offline_fidelity`: Loki answers > 4 MiB for the busy 2026-11-25 window, `grpc: received message larger than max` - pre-existing, independent of the fixes) |

**Before a cloud deployment: rotate `REDIS_PASSWORD`** - the PC's value was logged in clear and is still in the PC's
Loki volume; the cloud host gets a fresh one from `scripts/generate_cloud_env.py` anyway, never the PC's.
