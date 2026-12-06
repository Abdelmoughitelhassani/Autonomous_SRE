# Network exposure, secrets and Docker privileges (cloud readiness, phases A/B + finalisation 2026-11-28)

## Exposure model

* **Every published port is bound to `127.0.0.1`** (`docker-compose.yml`, `agents/compose.yaml`).
  On a Linux host Docker writes its own iptables rules, which **bypass ufw**: a port published on
  `0.0.0.0` is public even with `ufw deny`. The bind address is the protection; the provider
  firewall (only SSH open) is the second layer.
* **Not published at all**: PostgreSQL, Redis, the collector's self-metrics (8888), postgres-exporter,
  docker-socket-proxy. Containers reach them by DNS name on their network. Host access: `docker compose exec`.
* Fault-injection endpoints (`/internal/faults` on order/payment/inventory, `/control` on the traffic
  generator, the simulator API) are served only on loopback ports **and** require the bearer token
  (`INTERNAL_ADMIN_TOKEN`; an empty token rejects every request). Tokens are compared in constant time
  (`hmac.compare_digest`; `tests/unit/test_admin_tokens.py`).
* Prometheus: `--web.enable-lifecycle` removed (`/-/quit`, `/-/reload` now answer 403). The
  remote-write receiver is kept: Tempo's metrics-generator writes the service graph and span metrics
  through it; it is reachable only from `sre-net`.
* `tests/unit/test_compose_security.py` fails if a port is published on another address, if
  PostgreSQL/Redis are published, if a default password comes back, if a `.dockerignore` stops
  excluding secrets / evaluation data, or if the Docker isolation below is undone (R1/R2 checks).

## Access from another machine (e.g. a Windows PC to a cloud VM)

OpenSSH is built into Windows 10/11:

```
ssh -N -L 3000:127.0.0.1:3000 -L 9090:127.0.0.1:9090 -L 3100:127.0.0.1:3100 -L 8085:127.0.0.1:8085 user@SERVER
```

then open http://localhost:3000 on the PC. Nothing but SSH is reachable from the Internet.

## Secrets

| Variable | Rule |
|---|---|
| `GRAFANA_ADMIN_PASSWORD` | required: compose refuses an empty value; the container refuses `admin`, `password`, `changeme`, `change-me*`. Applied when `grafana-data` is first created; later: `docker compose exec grafana grafana cli admin reset-admin-password <new>` |
| `REDIS_PASSWORD` | required; letters and digits only (embedded in `REDIS_URL`). **Until 2026-11-28 it was logged in clear** in every `service_starting` (config `redis_url`): `safe_dict()` only checked key names. Fixed in `sre_common/redaction.py` (URL userinfo and secret query parameters removed from every log field, `tests/unit/test_redaction.py`); entries logged before the fix stay in Loki until its 7-day retention |
| `INTERNAL_ADMIN_TOKEN`, DB passwords | `.env.example` values are public placeholders: replace them on any shared or cloud host |

`make secrets` / `.\make.ps1 secrets` creates `.env` if needed and generates the required secrets
that are missing, without printing them (`make up` and `make sim-up` call it). On a cloud host use
`scripts/generate_cloud_env.py` instead ([cloud-transfer.md](cloud-transfer.md)).

`.env` and `agents/.env` never enter an image: the root `.dockerignore` excludes `**/.env*` and the
whole `agents/` directory (own build context), `agents/.dockerignore` excludes `**/.env*` (except
`.env.example`) and every `eval-data` (captures, window labels, ground truth). Evaluation data is
mounted at run time by the evaluator only. The docker-socket-proxy image is built from its own directory
(`observability/docker-socket-proxy/`: a Dockerfile and one script).

## Docker privileges of the telemetry plane (R1, R2, R3)

### Before (phase A/B, until 2026-11-28)

The collector ran as uid 0 with `/var/run/docker.sock` and `/var/lib/docker/containers` mounted:

* **R1** - the socket is root-equivalent (`:ro` on the mount does not restrict the API:
  `POST /containers/create` with a host bind mount = root on the host);
* **R2** - `/var/lib/docker/containers` (needed by `filelog` for the `*-json.log` files) also holds every
  container's `config.v2.json`, i.e. its environment: on 2026-11-26, 10 of 17 containers had a
  `*PASSWORD=` / `*TOKEN=` there. A path-filtering socket proxy does not fix this either: container
  inspect returns `Config.Env` too;
* **R3** - the HAProxy prototype studied in phase B missed containers started after the collector (3 of 9
  trials).

### Now (2026-11-28)

```
 containers --stdout/stderr--> dockerd --fluentd log driver--> 127.0.0.1:24224 --> otel-collector --> Loki
 /var/run/docker.sock <-- docker-socket-proxy <--(internal network docker-api)-- otel-collector-docker (docker_stats)
```

| Component | Identity | Docker access | Networks / ports |
|---|---|---|---|
| `otel-collector` (logs + traces) | image user 10001, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs | **none** (only its config file is mounted) | `sre-net` only; 4317/4318/24224 on 127.0.0.1 |
| `otel-collector-docker` (container metrics, since 2026-11-28) | same hardening | **none**; talks to the proxy | `sre-net`, `docker-api`; no published port |
| `docker-socket-proxy` | uid 10002 + supplementary group `DOCKER_SOCKET_GID` (socket owner group), `cap_drop: ALL`, `no-new-privileges`, read-only rootfs, 64 MiB / 32 pids | socket `:ro`, **through an allowlist** | `docker-api` only (`internal: true`), no published port |

**Logs (R2).** Every compose service uses Docker's `fluentd` log driver (`x-logging` in
`docker-compose.yml`, same block in `agents/compose.yaml`): the daemon pushes each line, with the compose
service label, to the collector's `fluentforward` receiver. The collector no longer mounts anything from
`/var/lib/docker`, so it cannot read `config.v2.json`; it no longer needs root either. `docker logs`
keeps working (Docker's dual-logging cache, 20 MB x 3 per container, like the former json-file files).

The record shape in Loki is unchanged: `transform/docker_logs` + `groupbyattrs` + `resource/docker_logs`
re-implement the former `filelog` operators (compose service -> `service_name`, JSON lines parsed into
structured metadata, `level` -> severity, `timestamp` -> record time, `trace_id`/`span_id`, `version` ->
`service_version`, the trailing `\n`, the app `stream` field dropped). **Equivalence test (2026-11-28)**:
the same 639 real lines (16 services: the 4 applications, simulator, orchestrator, traffic, db-migrate,
PostgreSQL, Redis, Grafana, Loki, Prometheus, Tempo, the collector, postgres-exporter; INFO / WARNING / ERROR
and free-text lines, taken from Loki) plus 27 edge cases (nested JSON, nulls, unicode, invalid JSON, a
20 000-character line, every level spelling) were replayed through the former pipeline (json-file +
filelog) and the new one (fluentd + fluentforward) into a throw-away Loki: **identical stream labels, lines,
structured metadata and timestamps for every entry** (only `log_file_name`, the container id the guard
already discarded, and `observed_timestamp` differ by construction).

Behaviour changes, all deliberate:

* `log_file_name` (container id) is gone from the structured metadata (the Loki guard never projected it).
* Only compose services configured with the driver are collected. Containers of other projects on the
  same Docker host (the former `filelog` read every `*-json.log`, including them, under `unknown`) and
  one-off `docker run` containers (daemon default driver) are no longer collected.
* Durability: lines are buffered by the daemon while the collector is down (`fluentd-async`) and retried;
  lines of a container that stops while the collector is down can be lost. The former `filelog` resumed
  from its checkpoint. The cutover itself lost ~40 s of logs of the old containers (2026-11-28 11:39:15 -
  11:39:54 UTC), once.

**Metrics (R1).** `docker_stats` talks to `tcp://docker-socket-proxy:2375`. The proxy
(`observability/docker-socket-proxy/proxy.py`, Python standard library only) is the only component that
touches the socket:

* **only `GET`** (405 otherwise); no request body, no `Upgrade` / `Expect` / `Transfer-Encoding` (400/403/417);
* **only four routes**, matched on the raw path (hex container ids only, no percent-encoding, no `..`,
  no `//`, optional `/v1.NN` prefix): `/containers/json`, `/containers/{id}/json`,
  `/containers/{id}/stats` (**`stream=false` required**), `/events` (**`filters` with `type=container`
  required**), each with an allowlist of query parameters (403 otherwise: e.g. `size`, `logs`, `archive`,
  `export`, `attach`, `exec`, `images`, `volumes`, `networks`, `info`, `version`, `secrets`, `swarm`...);
* the request sent to the socket is **rebuilt** (fixed headers, canonical path, re-encoded query,
  `Connection: close`): nothing the client sent is forwarded verbatim;
* answers are **projected**: inspect keeps `Id, Name, Created, Image, RestartCount, Driver, Platform`,
  `State` (without `Health` and its command output), `Config.{Hostname, Image}`, `HostConfig` CPU limits;
  the list keeps `Id, Names, Image, ImageID, Created, State, Status`; events keep the event fields and the
  actor's `name` / `image` / `exitCode`; `Action` / `status` are cut to the event name (Docker appends the
  exec command line: `exec_start: <cmd>` - **until 2026-11-28 that command line did reach the collector**);
  `State.Error` dropped. **No `Env`, no `Labels`, no mounts, no command line** reach the collector;
* `filters` keys allowlisted (list: `status`, `id`, `name`; events: `type`, `event`, `container`) - no
  `label=` oracle on the hidden labels;
* limits: 32 connections, 4 event streams, 16 upstream answers buffered at once (others wait), 8 KiB request
  heads, 1 MiB bodies; one JSON log line per request
  (route, status, 12-char container id - the audit trail used by the R3 check).

Tests: `tests/unit/test_docker_socket_proxy.py` (83 since the 2026-11-28 hardening: allow matrix, denied
requests including the `filters` keys outside the allowlists, malformed heads, projections - no `State.Error`,
event `Action` / `status` cut to the event name -, end to end against a fake daemon - a denied request never
reaches it -, chunked bodies, event streaming and close propagation, connection limit, upstream bound that
queues instead of refusing, health). Mutation of the new guards (filter allowlists, `State.Error`, event-name
cut, upstream semaphore): **5 mutants, 5 detected**. Historical (first version of the proxy, 73 tests):
12 mutants, 11 killed, the survivor being an equivalent mutant (the `%` path check is redundant with the route
patterns). Live checks on the running stack
are listed in the finalisation report section of [cloud-transfer.md](cloud-transfer.md).

Compatibility: the collector sees the same 14 metric names and **the same series with the same label
sets** through the proxy as through the socket (side-by-side bench, 18 containers, 252 series), 0 collector
error.

**Discovery (R3).** `scripts/verify_container_discovery.py` checks, on the running stack, that every
running container is polled, that a container started after the collector is polled and shows up in
Prometheus, that stopped / removed containers are no longer polled, that a re-created container is
followed under its new id, and - with `--allow-restarts` - that discovery survives a cut of the collector's
event stream (proxy restart), a container started while the proxy is down (event replayed from `since`) and a
collector restart. Results on the running stack (2026-11-28, `--runs 3 --allow-restarts`): **54/54 checks
passed** (plus 6/6 of a first run interrupted by a bug of the script itself, fixed): every running container
polled (16-17, 0 missed, 6 times); late containers polled after 4-17 s and visible in Prometheus; stopped and
removed containers never polled again; re-created containers followed under their new id, the old id never
polled; after a proxy restart 13-19 s; container started while the proxy was down 21-39 s (event replayed);
after a collector restart every running container polled again. A side-by-side bench before (5/5 late
containers through the proxy, identical to the direct socket) confirmed the HAProxy issue does not exist here.
Coverage limits: 3 runs on one Docker Desktop host; not tested: a Docker daemon restart, an events buffer
overflow (Docker keeps a bounded history for `since`), a proxy down for longer than that history.

### Residual risks (not solved, by design or by limitation)

1. **The proxy holds the socket.** A bug in `proxy.py` (stdlib HTTP parsing) could expose more of the API.
   Mitigations: no root, no capability, read-only rootfs, no route out of `docker-api`, only the collector
   can reach it, the upstream request is rebuilt, tests + mutants. It is ~520 lines, reviewed here, not
   externally audited.
2. **Read access stays.** Through the proxy the collector can still list containers and read their
   resource usage, names and images (that is what it monitors). A compromised collector could also hold
   the 4 event-stream slots or the 32 connections (a denial of service of its own monitoring; no
   privilege gain).
3. **Secrets are still environment variables** of the application containers: anyone with the socket
   (root on the host, the proxy) can read them. Moving them to files (`*_FILE`, compose `secrets:`) would
   need application changes - not done.
4. **The forward receiver has no authentication.** Any process on the host loopback, and any container on
   `sre-net`, can push log lines into Loki (as they already can through OTLP 4317/4318). Lines are
   attributed by the compose label they carry, so a compromised container could forge another service's
   stream. On the VM only SSH reaches the host.
5. **Coupling at start-up.** `docker_stats` exits its collector when the proxy is unreachable at start-up.
   Since 2026-11-28 it runs in `otel-collector-docker` only: logs and traces (`otel-collector`) no longer
   depend on the proxy; container metrics come back through `restart: unless-stopped` (back-off capped at
   1 min). No compose healthcheck on the collectors: the image is distroless (no shell / HTTP client).
7. **Log identity.** Until 2026-11-28 `merge_maps(..., "upsert")` let a JSON key of a line
   (`com.docker.compose.service`, `partial_*`) replace the driver's attributes (demonstrated on an isolated
   bench). Now the identity is pinned before the merge and the merge uses `insert`; `version` ->
   `service.version` stays content-derived (not an identity).
8. **Bench pollution.** The 2026-11-28 equivalence bench replayed 1 002 lines into the production Loki
   (streams `eq-*` / `eq2-*`); not deleted, they expire with the retention; the agents' guard ignores them.
6. **Discovery has no periodic re-sync** (a `docker_stats` property, with or without the proxy): if
   events were lost for good, a container would stay unmonitored until the collector restarts.
   `scripts/verify_container_discovery.py --runs 1` (without `--allow-restarts`) is the consistency check.

## Linux host notes

* Install Docker Engine from Docker's apt repository, not the snap package.
* `DOCKER_SOCKET_GID` must be the group of `/var/run/docker.sock` (`stat -c %g /var/run/docker.sock`,
  usually the `docker` group); `scripts/generate_cloud_env.py` and `make secrets` fill it in on Linux.
  With a wrong value the proxy stays unhealthy and the collector does not start.
* The fluentd log driver connects to `127.0.0.1:24224` from the daemon: keep the collector's port published
  on loopback; nothing else is needed on the host.
* `chmod 600 .env agents/.env`; generate both on the host: `python3 scripts/generate_cloud_env.py --out .`
  ([cloud-transfer.md](cloud-transfer.md)).
