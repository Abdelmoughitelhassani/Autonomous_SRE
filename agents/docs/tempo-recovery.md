# Tempo recovery procedure (NOT executed - awaiting explicit approval)

## Diagnosis (2026-10-17, read-only checks)

* `tempodb_blocklist_tenant_index_errors_total{tenant="single-tenant"}` keeps increasing (156 -> 182 during
  the day); Tempo logs, since 2026-09-22: `failed to poll or create index for tenant ... failed reading
  unknown blocks: unexpected end of JSON input`.
* Three block directories have a **zero-byte `meta.json`** (probably an unclean shutdown):
  `5776adba-c7ef-42e3-93c2-3826b1a4e6e3`, `7901ee91-fb0e-4c54-b07b-edb03fe61991`,
  `d426d2ca-7340-4270-a35e-3bcff24cf20f` (in `/var/tempo/blocks/single-tenant/`, volume
  `autonomous-sre_tempo-data`).
* Effect: the blocklist poll fails every cycle, so the querier sees **no backend block**. Only traces still
  held by the ingester (minutes) are readable; every older `trace_id` returns an empty trace
  (`/api/v2/traces/{id}` -> `{"trace":{}}`), searches inspect almost nothing, and the compactor cannot
  run (4 189 uncompacted blocks, tenant index from 2026-09-16).
* Ingestion is fine (`otelcol_exporter_send_failed_spans_total = 0`, `tempo_discarded_spans_total = 0`).
* Side note: Tempo 2.8 answers `/api/traces/{id}` with 404 even for readable traces; use `/api/v2/traces/{id}`.

## Option A (recommended): quarantine the three corrupt blocks

Data loss: only whatever those three blocks contained (their metadata is already gone, so Tempo cannot
read them anyway). Downtime: Tempo for ~1 minute (the OTel Collector retries / queues spans).

Run from the repository root (PowerShell or Git Bash; in Git Bash prefix `docker run ...` with
`MSYS_NO_PATHCONV=1`):

```bash
# 0. Backup the whole volume (reversible procedure)
docker compose stop tempo
docker run --rm -v autonomous-sre_tempo-data:/data -v "$PWD/backup":/backup alpine \
  tar czf /backup/tempo-data-$(date +%Y%m%d-%H%M).tgz -C /data .

# 1. Re-check the corrupt blocks (must list exactly the expected ones)
docker run --rm -v autonomous-sre_tempo-data:/data alpine sh -c \
  'cd /data/blocks/single-tenant && for d in */; do m="$d/meta.json"; [ -f "$m" ] && [ ! -s "$m" ] && echo "$d"; done'

# 2. Move them OUT of the tenant directory (quarantine, not delete)
docker run --rm -v autonomous-sre_tempo-data:/data alpine sh -c '
  mkdir -p /data/quarantine &&
  for b in 5776adba-c7ef-42e3-93c2-3826b1a4e6e3 7901ee91-fb0e-4c54-b07b-edb03fe61991 d426d2ca-7340-4270-a35e-3bcff24cf20f; do
    mv /data/blocks/single-tenant/$b /data/quarantine/; done; ls /data/quarantine'

# 3. Restart and verify
docker compose start tempo
```

Verification (all must hold before closing):

1. `tempodb_blocklist_tenant_index_errors_total` stops increasing (watch two poll cycles, ~10 min).
2. `tempodb_blocklist_length{tenant="single-tenant"}` is now exported.
3. An old trace becomes readable, e.g. a `trace_id` taken from an `order-service` log line of the
   2026-10-17 15:34 UTC incident window: `curl localhost:3200/api/v2/traces/<id>` returns spans.
4. `tempodb_compaction_outstanding_blocks` rises, then decreases (compactor resumes).
5. `docker compose run --rm --no-deps tests pytest -q tests/integration/test_observability.py` passes.

Rollback: `docker compose stop tempo`, restore the tarball into the volume
(`tar xzf ... -C /data` after emptying it), `docker compose start tempo`.

## Option B (fallback): reset the Tempo volume

Only if A does not stop the poll errors. Loses **all** stored traces (Loki and Prometheus are untouched):
`docker compose stop tempo && docker volume rm autonomous-sre_tempo-data && docker compose up -d tempo`.

## After recovery

The trace windows of the 2026-10-17 Groq trials (`agents/eval-data/datasets/groq-2026-10-17`) may become
readable again; captures for the future Trace Analysis Agent should then be taken (Tempo stores 48 h).
