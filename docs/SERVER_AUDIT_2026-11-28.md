# InsiEDR Server Audit: Logs → Model → Risk Score → Dashboard (2026-11-28)

Scope: `InsiEDR_Server` at `main` (`f8c1983`, Kafka + protobuf integration), checked against the
shipping Rust agent in `InsiEDR_agent` (`src/transport/client.rs`, `src/core/config.rs`,
`src/protocol/payload.rs`). This was a static code audit. No tests or containers were run.

## Deployment target (all plans must fit this)

| | |
|---|---|
| Host | SASTRA private VM, `172.16.22.198` |
| CPU / RAM / Disk | 12 cores / **16 GB** / 512 GB **mechanical HDD** |
| Runtime | **Docker Compose behind nginx** (ports 80/443). Not bare uvicorn. |
| Agents | Windows lab PCs on the 172.16.x campus LAN |

Constraints this creates: memory is the first limit and disk random I/O the second. Software that runs on
Java (Elasticsearch, Spark, Flink) is out. Heavy jobs run at night. Storage on the same HDD is never treated as a backup.

### RAM budget (container limits)

| Service | Before E1 | Set in compose (E1/E2) |
|---|---|---|
| PostgreSQL | 2.0 GB | 2048 MiB |
| ClickHouse | 3.5 GB | 3584 MiB |
| Redis | 1.5 GB | 1024 MiB (maxmemory 512 MB; E1 lowered the limit) |
| Backend (FastAPI) | 1.8 GB | 1792 MiB |
| nginx | 0.25 GB | 256 MiB |
| Kafka (overlay) | 1.0 GB | 1024 MiB (+ `kafka-init` one-shot 256 MiB) |
| Monitoring overlay | n/a | 992 MiB: Prometheus 384, Grafana 256, cAdvisor 160, node-exporter 64, postgres-exporter 64, redis-exporter 32, blackbox-exporter 32 |
| MinIO (sds profile) | n/a | 512 MiB (+ `minio-init` one-shot 128 MiB) |
| Auto-heal watcher | n/a | 64 MiB (scheduler not added yet, F3) |
| Model worker (nightly only, ~01:00 UTC) | n/a | not added yet (2.0 GB peak planned) |
| **Total** | **≈ 10 GB** | **8768 MiB base; 10784 MiB (≈ 10.5 GiB) with Kafka + monitoring; 11296 MiB (≈ 11.0 GiB) with MinIO too. ≈ 13 GiB nightly peak once the model worker lands** |

This leaves about 2.5–3 GB of headroom for the OS and page cache. Rule: no new always-on service is added
without updating this table. Every service must have `mem_limit`, a healthcheck and log rotation.

## End-to-end flow as it actually runs today

```
Rust agent (default: use_batch_ingest=true, protobuf, AES-GCM)
  └─ POST /api/v1/ingest/batch  (or WS /api/v1/ingest/ws)
       └─ ingestion.py: auth → decode → admission → submit_telemetry
            └─ (Kafka overlay? → KafkaBuffer → consumer) → persist_batch()
                 └─ HybridStorage.store_raw_payload → PG + clickhouse_outbox   ✅ stored
                 └─ risk pipeline                                              ❌ NEVER CALLED (F1)
  └─ POST /api/logs (legacy, only if use_batch_ingest=false)
       └─ persist_legacy() → process_telemetry_risk()   (only if detection pipeline enabled: F4)
            └─ extract_features skips status="critical" collectors        ❌ (F2)
            └─ get_cached_ml_detector → Redis key never written            ❌ (F3)
            └─ save_risk_event (CH first, then PG)                          ⚠️ (F12)
Dashboard
  └─ /api/v1/endpoints → latest risk_events (PG) → shows 0 / LOW when no risk events exist
  └─ Log Explorer /api/v1/events/search → collector_results (PG)            ✅ works
  └─ /ws/soc ← "soc" topic only; risk events go to "threats"               ⚠️ (F16)
```

**Bottom line:** logs are received, stored, and visible in the Log Explorer table. With the default
agent and default config, **no risk score is ever computed**, and the model never scores real
telemetry. The dashboard risk column is therefore always 0 / LOW.

---

## Confidence score

| | Before patch | After all P0 + P1 fixes |
|---|---|---|
| Logs received and stored | 85% | 95% |
| Logs reach the scoring pipeline | **10%** (legacy route only, off by default) | 90% |
| Model (V3) contributes to the score | **0%** (no producer, no scheduler, not in image) | 75% (needs 22 days of history by design) |
| Risk score correct on dashboard | **15%** | 85% |
| Logs shown in the dashboard log table | 80% | 90% |
| Middleware / deployment correctness | 55% | 85% |
| Security posture of the integration | 45% | 85% |
| **Overall end-to-end confidence** | **≈ 30 / 100** | **≈ 85 / 100** |

The remaining ~15% after the fixes: the model needs 22 consecutive complete days before it emits
anything; the "attested daily40" feature contract must be validated with real agents; and live
load or soak tests have not been run.

---

## Findings and fix plans

Severity: **P0** breaks the core pipeline · **P1** security or reliability defect · **P2** correctness or hygiene.
Each item is sized for one chat session.

### F1 (P0): The batch ingest route never runs risk scoring
- **Status:** fixed in f9d5e90 (`server/risk/dispatch.py` queued `risk_eval` job; batch, WS, Kafka and legacy routes share it; inline fallback without a queue; `tests/test_batch_risk_pipeline.py`).
- **Where:** `server/api/ingestion.py:383` `persist_batch()`. Only `server/api/ingest.py:496`
  (legacy `/api/logs`) and RAM mode (`server/storage/ram_telemetry.py:637`) call `process_telemetry_risk`.
- **Impact:** The Rust agent defaults to `use_batch_ingest=true` (`InsiEDR_agent/src/core/config.rs:252`), so
  every production batch is stored without being scored. No `risk_events` are written, and the dashboard shows 0/LOW.
- **Plan:**
  1. Extract a shared `post_persist_risk(storage, payload, tenant_id)` helper from `persist_legacy`
     (risk evaluation plus the `alert.created` notification).
  2. Call it from `persist_batch` when `persisted` is true and `risk_in_replay` is false.
  3. Run it **off the ACK path**. Enqueue a `risk_eval` job on the existing `TaskWorker`
     (`server/task_queue.py`, which currently registers only `webhook_alert`) with handler
     `process_telemetry_risk`. This keeps the 10s Kafka receipt and the agent ACK latency bounded.
     Keep a synchronous fallback for tests.
  4. Point the legacy route at the same queued path.
- **Accept when:** a protobuf batch posted to `/api/v1/ingest/batch` produces a `risk_events` row, and
  `/api/v1/endpoints` returns a non-zero `risk_score` for an LSASS fixture. Add `tests/test_batch_risk_pipeline.py`.

### F2 (P0): Critical collectors are dropped from feature extraction
- **Where:** `server/risk/pipeline.py:69` (`if col.get("status") != "success": continue`) and
  `server/ingestion/models.py:198`, which defaults events with critical priority to `status="critical"`.
- **Impact:** The agent marks LSASS dumps (`lsass.rs:199`), memory injection (`memory_scanner.rs:363`),
  WMI persistence (`wmi_activity.rs:489`) and IOA alerts (`insiedr-service.rs:1158`) as
  `status="critical"`. As a result `credential_dumping_suspected`, `threats_detected` and similar features never reach
  `heuristics/detector.py`, so S1_CRED_DUMP (100) and S1_INJECTION (85) cannot fire. The legacy
  validator also counts "critical" as a failure.
- **Plan:**
  1. Treat `status in ("success", "critical")` as data-bearing in `extract_features_from_payload`.
  2. In `batch_to_internal_payload`, keep `priority` and `status` separate. Do not derive a
     "critical" status from priority alone.
  3. Align `validate_collector_results` summary counting with the agent's `payload.rs:261`, or document
     "critical = success with alert" in `shared/protocol` and on both sides.
- **Accept when:** fixture tests show that an LSASS critical collector yields `S1_CRED_DUMP` with risk ≥ 90 through both routes.

### F3 (P0): Model V3 is not connected to live telemetry
> **Scope change (2026-11-28, owner decision):** the model itself (training, `model/*.py`, artifacts) is out of
> scope. The server side will be made **ready to plug in any model folder**. See **Phase M: model integration
> layer** below, which replaces the plan in this section. The analysis here is kept for reference.
- **Where:** `server/risk/daily_rollup.py` reads `endpoint_daily_feature_rollups`, but **nothing writes it**
  (only `scripts/demo_simulate_model_v3.py`). `scripts/run_daily_model_pipeline.py` has no scheduler.
  The `Dockerfile` copies only `model/run/schema.json`, not `predict.py`, `core.py`, the artifacts or
  `model/.venv`. `ModelV3Worker` therefore raises `FileNotFoundError`.
- **Impact:** `get_cached_ml_detector()` always returns `None`, so the model never contributes to the score.
- **Plan:**
  1. Build the **daily40 producer**: a nightly job that aggregates `collector_results` and `telemetry_events` per
     `(agent_id, UTC day)` into `endpoint_daily_feature_rollups`, with `observation_complete`, coverage flags
     and `feature_contract_version` filled in. Follow `model/INPUT_DATA_REQUIREMENTS.md` and
     `server/risk/daily_adapter.py` `RAW_FEATURES`. Never write zeros for missing sensors.
  2. Add a `model-worker` image (or a stage in `Dockerfile`) that installs `model/requirements.txt` into
     `/app/model/.venv` and copies `model/*.py` and the artifacts.
  3. Add a single-instance scheduler service in compose (supercronic or a loop container) that runs the
     producer at 00:30 UTC and `run_daily_model_pipeline.py` at 01:00 UTC.
  4. Use a Redis client with normal timeouts for the writer. The script reuses
     `ml_cache._redis_client`, which has a 20 ms socket timeout, so `hset` can silently fail.
- **Accept when:** after a seeded 22-day replay, `insiedr:ml:endpoint:<id>` exists and the `ml_pipeline`
  detector appears in `correlated_signals_json`.

### F4 (P0): The detection pipeline is off by default and nothing checks it
> **Deferred by owner (2026-11-28).** The owner controls `INSIEDR_ENABLE_DETECTION_PIPELINE` on the VM. Scoring
> (F1) runs only when it is `true`.
- **Where:** `.env.example:126` `INSIEDR_ENABLE_DETECTION_PIPELINE=false`. `docker-compose.yml` does not set it.
  `config.validate_production_readiness` does not check it.
- **Plan:** Default it to `true` in compose and the template. Log a loud startup warning and expose
  `detection_pipeline: disabled` in `/api/v1/system/health` and the dashboard health banner when it is off.
  Add a production readiness check that requires `INSIEDR_ACKNOWLEDGE_DETECTION_DISABLED=true` to run with it off.
- **Accept when:** a fresh `docker compose up` scores the first batch.

### F5 (P1): Agent registration can take over existing identities
- **Where:** `server/api/ingestion.py:636` and `server/storage/repositories/fleet_repo.py:1086`.
- **Impact:** Anyone holding the shared enrollment token can register an **existing** `endpoint_id`. The
  server issues a new token and also sets `revoked = FALSE`, which revives revoked agents. With auth not
  enforced, registration is fully unauthenticated.
- **Plan:** Reject enrollment-token registration when the credential already exists (409), unless the
  caller authenticates with the current agent token (rotation) or an operator token with
  `operator:containment`. Never clear `revoked` on rotation. Audit-log every issuance in
  `command_audit_log`. Optionally use one-time enrollment tokens.
- **Accept when:** tests cover re-registration with the enrollment token → 409, revoked agent → 403, and self-rotation → 200.

> **Status: done in d0abcf6 (with F9, F19, F20).** `register_agent` + `FleetRepository.register_agent_credential`:
> a new `endpoint_id` enrolls with the enrollment token (200); an enrolled one gets **409** unless the request carries
> that agent's own **current** token (`Authorization: Bearer`), which rotates it (200, old token valid for 24 h);
> a revoked credential gets **403** and registration never clears `revoked`. Writes are conditional
> (`ON CONFLICT DO NOTHING`, `UPDATE … WHERE token_hash = current AND revoked = FALSE`), so concurrent
> registrations cannot both win. Every issuance (same transaction) and refusal writes a `command_audit_log` row:
> command `agent.credential.register`, actor `enrollment` / `agent:<id>` / `anonymous`, the real client IP from
> `deps.extract_client_ip`, status `issued` / `rotated` / `refused_exists` / `refused_revoked` /
> `refused_unauthenticated` / `refused_identity_mismatch`. The operator-token path in the plan no longer exists (F6).
> **Agent compatibility (read from `InsiEDR_agent`, not changed):** the agent calls `register_agent` only (a) at
> start-up when its config has no `agent_token`, and (b) after a batch gets 401/403 (and in the strict egress
> profile when a refresh is pending). It always sends only `X-Enrollment-Token`, never its bearer, and persists the
> issued token to its config file. So a normal restart does **not** re-register and keeps working. What now differs:
> an agent whose config lost its token (reinstall, unwritable config, no config file) while the server still holds
> its credential gets 409, logs it, keeps all events in its spool and retries every 15 s. Recovery is an operator
> action: `DELETE FROM agent_credentials WHERE agent_id = '<id>';` then the agent's next retry enrolls. Agent ids
> default to `AGENT-<hostname>`, which is why the enrollment token alone must not re-issue.

### F6 (P1): One dashboard for everyone, with no roles and no login (owner decision, 2026-11-28)
- **Decision:** Remove the admin and analyst roles and the dashboard token login entirely.
  Everyone who opens the dashboard gets the same full view and actions.
- **Where:** `server/security/rbac.py` (roles and permissions), `server/api/deps.py` `require_operator`,
  `server/api/auth.py` and `server/api/operator_sessions.py` (session login),
  `frontend/src/app/App.tsx` (the "Enter your analyst or admin token" prompt),
  `frontend/src/components/auth/OperatorGate.tsx`, `frontend/src/stores/session.store.ts`,
  `INSIEDR_OPERATOR_API_KEY` / `INSIEDR_OPERATOR_ROLES` in config and `.env.example`, and the per-role checks
  in `server/api/agents.py`, the `server/api/v1/*` routers, `model_review.py` and `/ws/soc`.
- **Plan:**
  1. Replace `require_operator(...)` with one `dashboard_principal()` dependency. It always returns a single
     principal (`actor="dashboard"`, default tenant) and records the client IP. Delete the role tables
     and permission checks.
  2. Remove the login, logout and session API, the `OperatorGate` component and the token prompt. The dashboard
     opens directly on the overview page.
  3. Remove the operator key and role settings from config, `.env.example`, the production readiness check,
     the Kubernetes `app.env` and the tests. Rewrite the RBAC tests to assert that there is a single principal.
  4. **Replace the login with network-level safety, because the dashboard can isolate and terminate endpoints:**
     - In nginx, allow dashboard paths (`/`, `/dashboard/`, `/api/*` except agent ingest, and `/ws/soc`) only from a
       configurable SOC IP list (`DASHBOARD_ALLOW_CIDRS`, for example the admin PCs) and deny everyone else.
       Agent paths (`/api/v1/ingest/*`, `/api/v1/agent/*`, `/api/agent/*`, `/api/logs`) stay open to the lab LAN.
     - Keep `command_audit_log` for every containment or remediation action, recorded with the real client
       IP (shared with F7).
     - Add a confirmation dialog in the UI before isolate, terminate, lock and rollback.
- **Accept when:** the dashboard loads with no prompt from an allowed IP, returns 403 from a lab PC IP, and agents
  keep ingesting. Every action appears in the audit log with its source IP.

> **Status: done in 9cdc46f (backend), 5686813 (dashboard) and fcc396c (nginx)** (branch `feat/one-dashboard-f6`, not
> merged). `server/api/deps.py` has one `DashboardPrincipal` (actor `dashboard`, default tenant, stable analyst id,
> client IP) and one `dashboard_principal` dependency that never denies; `require_operator`, `rbac.py`, `auth.py`,
> `operator_sessions.py` and the operator key/role/tenant settings are gone, and `/api/auth/session` returns 404.
> `INSIEDR_AUTH_ENFORCED` now only controls agent authentication, which is unchanged (agent tokens, enrollment token,
> `X-Agent-Token`). Every containment, remediation and case-evidence action is written to `command_audit_log` with
> `actor_id = actor_role = "dashboard"` and the real client IP (F7 helper). The dashboard opens without a prompt;
> isolate, release isolation, lock, terminate and roll back are on a new **Containment Actions** card on the
> Endpoints page, each behind a confirmation dialog that names the hostname (the dashboard had no such buttons
> before). nginx restricts dashboard paths with `DASHBOARD_ALLOW_CIDRS`. Added beyond the plan: a same-origin check
> (`server/security/same_origin.py`) rejects browser cross-site POST/PUT/PATCH/DELETE with 403, because without a token
> any web page opened on an allowed admin PC could otherwise fire `/api/agents/{id}/isolate`; agents and scripts send
> no `Origin` and are unaffected. F5's "operator token with `operator:containment`" rotation path no longer exists.
> `nginx -t` was not run (no Docker on the build PC); the allow-list rendering was tested with `sh`.
>
> **Deploy notes:**
> 1. In `.env` on the VM, set the admin PCs, for example `DASHBOARD_ALLOW_CIDRS=172.16.22.0/24` (comma or space
>    separated; single IPs are fine). The owner chooses the list. If it is unset, nginx allows everyone and logs a
>    loud warning on start (`docker compose logs nginx`), so a deploy never locks the owner out; invalid entries are
>    skipped with an error. `127.0.0.1` is always allowed.
> 2. `docker compose up -d --build backend nginx`. Check from an admin PC that the dashboard opens with no prompt,
>    from a lab PC that `http://172.16.22.198/` returns 403, and that agents keep ingesting (`/api/v1/ingest/*`,
>    `/api/logs` and `/api/agent/*` are not restricted).
> 3. Old `INSIEDR_OPERATOR_API_KEY`, `INSIEDR_OPERATOR_ROLES` and `INSIEDR_OPERATOR_TENANTS` values in `.env` become
>    unused and can be deleted. One exception: if `INSIEDR_SECRET_KEY` is not set, `INSIEDR_OPERATOR_API_KEY` is still
>    the fallback secret for snapshot and cursor tokens (`snapshot_service.py`, `telemetry_cursor.py`); set
>    `INSIEDR_SECRET_KEY` before deleting it, or open log-explorer cursors are invalidated once.
> 4. Rollback: revert the three commits and restore the `INSIEDR_OPERATOR_*` values (the owner has ruled out bringing
>    roles back, so this is for emergencies only).

### F7 (P1): Forwarded headers are trusted from untrusted peers
- **Where:** `server/api/deps.py:71` `extract_client_ip` trusts the first `X-Forwarded-For` entry unconditionally (it
  feeds the audit log). `ingestion.py:167` and `ingest.py:293` trust `X-Forwarded-Proto` from **any** RFC1918
  peer, which includes LAN agents when the backend is reached directly. `nginx.conf` uses
  `$proxy_add_x_forwarded_for`, which passes through client-supplied values.
- **Plan:** Add `INSIEDR_TRUSTED_PROXIES` (a CIDR list that defaults to the compose network) and one shared
  `resolve_client(request)` helper used everywhere. In nginx, set `X-Forwarded-For $remote_addr`. Remove the
  duplicated `_is_https_request` and inline checks.

> **Status: done in 9cdc46f and fcc396c (with F6).** `INSIEDR_TRUSTED_PROXIES` (CIDR list) defaults to the Docker
> networks `172.17.0.0/16,172.18.0.0/16,172.19.0.0/16,172.20.0.0/14`, deliberately **not** all of 172.16.0.0/12 because
> the lab agents live on 172.16.x. `deps.extract_client_ip` is the one helper for every recorded client IP: it honours
> `X-Real-IP`, then the right-most `X-Forwarded-For` entry, only when the socket peer is a trusted proxy, and otherwise
> uses the peer. `deps.is_https_request` replaces the duplicated RFC1918 `X-Forwarded-Proto` checks in `ingestion.py`
> and `ingest.py` (loopback and trusted proxies only). nginx sends `X-Forwarded-For $remote_addr`. Deploy check: run
> `docker network inspect <project>_edge` and confirm its subnet is inside the default list; if Docker picked another
> range, set `INSIEDR_TRUSTED_PROXIES` to it, otherwise the audit log records nginx's address instead of the client.

### F8 (P1): Edge and TLS configuration gaps
- **Where:** `nginx/nginx.conf`. Port 80 serves the full dashboard and the ingest API in plaintext. There is
  no HSTS or security headers. `limit_conn_zone` is declared but never applied. Certificates are mounted read-write, and the entrypoint
  runs `apk add` at runtime.
- **Also:** `config.py:376` production readiness *requires* static `INSIEDR_AGENT_TOKENS` or a bearer token, but the agent
  enrolls through DB credentials. Production startup therefore fails, or forces a shared token.
- **Plan:** Port 80 should return a 301 to 443 (keep `/api/health/live` for the probe). Add HSTS,
  `X-Content-Type-Options`, `frame-ancestors` and a CSP. Apply `limit_conn agent_connections` on the ingest locations.
  Mount certificates read-only. Change readiness to accept static tokens **or** `INSIEDR_ENROLLMENT_TOKEN` plus DB credentials.

### F9 (P1): The batch route skips replay and freshness checks
- **Where:** `server/api/ingestion.py` and `server/ingestion/models.py`. The legacy route enforces `_validate_age`
  (`ingest.py:76`). The batch route accepts any `event_time`, including future ones. Plain (unencrypted) JSON and protobuf
  batches (`tls-batch-v1`, `tls-protobuf-v1`) are accepted whatever `INSIEDR_ENABLE_PLAINTEXT_CRYPTO` says.
- **Plan:** Clamp or reject events outside `[now - replay_window, now + 5 min]` and report rejected
  counts in the ACK. Add `INSIEDR_REQUIRE_PAYLOAD_ENCRYPTION` (default true in production) so that unencrypted batches are
  rejected unless TLS client auth is in place.

> **Status: done in d0abcf6.** `ingestion._screen_batch` runs on the HTTP route and the
> WebSocket pipeline after the identity check (Kafka records come only from these, so they are screened before
> they are buffered; they are not re-screened at consume time so consumer lag cannot age events out).
> Events outside `[now - INSIEDR_REPLAY_WINDOW_HOURS, now + 5 min]` (same bounds as `_validate_age`,
> `models.screen_event_times`) are dropped, counted in the new ACK field `rejected_events` and the
> `ingest_rejected_events_total` metric; if every event is out of window the batch gets 422. `accepted_events`
> stays the batch size, because the Rust agent only releases a batch when it equals the count it sent (a smaller
> value would make it resend forever). `INSIEDR_REQUIRE_PAYLOAD_ENCRYPTION` (default true when `INSIEDR_ENV` is
> production) refuses `tls-batch-v1` / `tls-protobuf-v1` envelopes with 415; the agent always sends AES-GCM or HPKE
> envelopes, so it is unaffected. Note: the code default replay window is 24 h; `.env.example` sets 720 h. Agents
> offline longer than the window lose those events (acknowledged, not stored), so keep 720 h in the deployed `.env`.

### F10 (P1): Event-loop blocking on the legacy ingest route
- **Where:** `server/api/ingest.py:214`. `threading.BoundedSemaphore.acquire(timeout=2.0)` runs **on the event loop**,
  so under load every request, WebSocket and SSE stalls for up to 2s. `server/app.py` also calls `time.sleep(2)` and runs migrations in the async lifespan.
- **Plan:** Replace it with an `anyio.CapacityLimiter` or `asyncio.Semaphore` plus `wait_for`. Move the startup retry
  loop and `ensure_migrations` to `anyio.to_thread.run_sync`.

### F11 (P1): Kafka consumer poison pill and thread starvation
- **Where:** `server/ingestion/kafka_buffer.py:740`. Any non-`ValueError` exception (AES `InvalidTag`,
  `KeyError` from a malformed record, IngestError ≥ 500) pauses the partition and retries **forever**, with no
  attempt cap and no DLQ. One bad record blocks every agent hashed to that partition, and those agents get 503s.
  Separately, `submit()` blocks an anyio worker thread for up to 10s per request (the default limiter is 40 threads),
  and the legacy path runs risk scoring synchronously inside the consumer, inside that same 10s budget.
- **Plan:**
  1. Classify errors. Decrypt, decode and validation errors go to `insiedr.telemetry.dlq.v1` (or the existing file DLQ) and the
     offset is committed. Transient storage errors keep the retry with capped backoff and a metric.
  2. Move risk scoring off the consumer (shared with F1).
  3. Size a dedicated `CapacityLimiter` for Kafka submits so they cannot starve DB reads.
  4. Add a readiness signal when a partition has been paused longer than N seconds.

### F12 (P1): Risk event persistence order defeats the authoritative store
> **Status: done in d3136f3** (branch `claude/live-telemetry-l4-1435fb`, on top of L2). `PostgresStorage.save_risk_event`
> inserts the `risk_events` row (`RETURNING id, created_at`) and a `risk_events` row in `clickhouse_outbox` in the same
> transaction; if the outbox insert fails on PostgreSQL, both roll back and the caller sees the error. SQLite demo
> databases without a usable outbox keep the risk row. `ThreatRepository.save_risk_event` writes PostgreSQL only;
> the reconciler replicates the row (`ClickHouseStorage.replicate_outbox_batch` turns the JSON `created_at` back into a
> datetime). The ClickHouse id is `uuid5(namespace, "risk_events:<pg id>")`, so a replay inserts the same id, ready for
> the `ReplacingMergeTree` move in E3. `list_risk_events` (alerts, fleet, endpoints, stats, export) reads PostgreSQL.
> F1 pipeline check: `dispatch.evaluate_and_notify` → `process_telemetry_risk` → `storage.save_risk_event` →
> `HybridStorage` → `ThreatRepository` → PostgreSQL; `risk.updated`/`alert.created` are published after that commit,
> so a dashboard refetch on `risk.updated` now finds the row (before, the list preferred ClickHouse, which received
> risk events through the async batcher and could lag or miss them). A PostgreSQL save failure is still caught by
> the pipeline, now logged at ERROR. `get_user_risk_scores` and `list_anomalies` still prefer ClickHouse (analytics;
> follow-up if they need to be exact). `save_model_output` keeps its ClickHouse-then-PostgreSQL order (model code,
> out of scope here).
- **Where:** `server/storage/repositories/threat_repo.py:42`. It writes ClickHouse first. If that raises, the
  **PostgreSQL write never happens**, and the pipeline swallows the error. Risk events also bypass the
  transactional outbox. `list_risk_events` prefers ClickHouse, which can be stale or partial compared with PostgreSQL.
- **Plan:** Write to PostgreSQL first, inside a transaction that also enqueues a `risk_events` outbox row. Let the
  reconciler replicate it to ClickHouse. Read the dashboard and fleet views from PostgreSQL, and keep ClickHouse for analytics.

### F13 (P2): Reconciler head-of-line blocking
> **Status: done in d3136f3.** `ReplicationReconciler.reconcile_once` classifies a failed claim
> (`classify_replication_error`): **transient** (connection/timeout/OS errors, `OperationalError`, "unavailable",
> ClickHouse codes such as 159/209/210/241/243/252) releases the whole claim with the usual backoff and never
> quarantines, whatever the attempt count; **data** (`ValueError`/`TypeError`/`KeyError`, `DataError`, ClickHouse codes
> such as 6/27/41/53/70/117/376) and **unknown** errors bisect the claim: only segments known to fail are split, so one
> poison row in n costs about 2·log2(n) extra inserts, capped by `INSIEDR_OUTBOX_MAX_BISECT_INSERTS` (32); rows left
> untried go back to pending with no delay. Healthy rows complete under the same fenced claim and advance the
> watermark. An isolated row is quarantined through `OutboxRepository.quarantine` (into
> `clickhouse_outbox_quarantine`) only when its error is a **data** error and it has reached
> `INSIEDR_OUTBOX_QUARANTINE_AFTER` (5) attempts; otherwise it is released alone with backoff
> (`OutboxRepository.release(..., ids=...)`). A transient error during bisection keeps the completed rows and
> releases the rest. Visibility: `/internal/metrics` gains `insiedr_replication_quarantined_total`,
> `insiedr_replication_bisected_batches_total`, `insiedr_replication_bisect_inserts_total`,
> `insiedr_replication_failures_total{class}` and `insiedr_replication_rows_completed_total`; the operations snapshot
> (`/api/v1/operations/health`, `/api/v1/system/health`) raises `replication_quarantine` while any outbox row is
> quarantined, and quarantined rows no longer hold `replication_lag` on. The storage health page shows the count.
> Note: the replicated watermark skips a quarantined telemetry row (it is no longer pending), so the L2 router may
> serve that period from ClickHouse without it until the row is replayed.
> **Operator commands** (inspect, then replay or discard):
> `SELECT quarantine_id, outbox_id, target_table, attempts, error_reason, quarantined_at FROM clickhouse_outbox_quarantine ORDER BY quarantined_at DESC LIMIT 20;`
> replay after fixing the cause: `UPDATE clickhouse_outbox SET status = 'pending', attempts = 0, next_attempt_at = NULL WHERE status = 'quarantined' AND outbox_id IN (...);`
> discard: `DELETE FROM clickhouse_outbox WHERE status = 'quarantined' AND outbox_id IN (...);` (the copy in
> `clickhouse_outbox_quarantine` stays as evidence).
- **Where:** `server/storage/reconciler.py:113`. One poison outbox row fails the whole claimed batch on every retry
  (up to a 300s backoff), so ClickHouse replication, `telemetry_events` and analytics freeze.
- **Plan:** When a batch fails, bisect it to isolate the bad rows. After N attempts with a non-transient error class, move the row to
  `quarantined` and raise an operations alert. Healthy rows keep flowing.

### F14 (P1): Batch username fallback "SYSTEM" pollutes user baselines
- **Where:** `server/ingestion/models.py:180`. Payloads without a username become `"SYSTEM"`, and
  `BaselineEngine` keys user baselines by username, so every host shares one "SYSTEM" baseline. This produces cross-host
  contamination and inflated or deflated z-scores.
- **Plan:** Leave `username` empty (or use the agent's `active_username`) when it is unknown. Skip the user baseline when
  the username is empty or a system account (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, names ending in `$`). Confirm the agent sends
  `active_username` in the batch header.

### F15 (P2): Route shadowing hides the tamper-alerts endpoint
- **Where:** `server/api/agents.py:114` `GET /agents/{agent_id}` is registered before `:685`
  `GET /agents/tamper-alerts`, so the second route is unreachable.
- **Plan:** Register static routes before parameterized ones, or rename the route to `/agents/_/tamper-alerts`. Add a route-table test.

### F16 (P2): Live dashboard updates do not cover risk on the batch route
- **Status:** fixed in f9d5e90 (`risk.updated` + `alert.created` on `/ws/soc` after scoring, `endpoint.status` from the batch route; dashboard invalidates endpoint/risk/alert queries in `SOCLayout`).
- **Where:** `server/api/events.py:227` publishes risk to the `threats` topic, but `/ws/soc` subscribes to `soc` only.
  `persist_batch` emits no `endpoint.status` or `alert.created`. The dashboard therefore refreshes risk only by polling.
- **Plan:** After risk evaluation (F1), publish `alert.created` or a new `risk.updated` SOC message with
  `{endpoint_id, risk_score, risk_level}` from one shared helper. Add `endpoint.status` to the batch route as well.
  Update `SOC_MESSAGE_TYPES` and the front-end handler to invalidate the endpoints query.

### F17 (P1): Deployment drift in compose
- **Where:** `docker-compose.yml` backend volumes. Host `./server/dashboard/dist` is bind-mounted **over** the
  frontend assets built in the image, which is stale or fails if missing (`create_host_path: false`). A single file,
  `server/storage/telemetry_queries.py`, is also bind-mounted over the image. `Dockerfile.backend` and `Dockerfile.frontend`
  are unused. There is no model worker or scheduler service (F3), and no Kafka in the base stack.
- **Plan:** Remove both source bind mounts so the image is the source of truth. Delete or wire up the unused Dockerfiles.
  Add the `model-worker` and scheduler services. Document the overlay order
  (`-f docker-compose.yml -f docker-compose.kafka.yml [-f docker-compose.sds.yml]`).

> **Status: done in 16654ce + 43129d6** (compose part). Removed the backend bind mounts of `./server/dashboard/dist` and
> `./server/storage/telemetry_queries.py`. The image is the source of truth: Dockerfile stage 1 builds the current
> frontend from `frontend/` alone (checked with Node 24 + `npm ci && npm run build`), so `docker compose up -d --build`
> is the whole deploy, and the L1/L2/L3/L4 deploy notes are updated. `Dockerfile.backend` and `Dockerfile.frontend`
> are **kept**: the CI `images` job builds `Dockerfile.$COMPONENT` and pushes them for `deploy/kubernetes` (E8), and
> `tests/test_protobuf_ingest.py` checks `Dockerfile.backend`. The overlay order is documented at the top of
> `docker-compose.yml`. The model-worker and scheduler services stay with F3.

### F18 (P2): Architecture documentation does not match the code
- **Where:** `docs/ARCHITECTURE.md` §2 claims "8x ML background workers" via `task_queue.py`. The task queue
  handles only `webhook_alert`, and `app.state.ml_executor` is always `None`. The ML boundary description also omits the
  daily40 / Redis cache design.
- **Plan:** Update it after F1 and F3 land so it describes the real flow. Use the diagram at the top of this file.

### F19 (P2): The WebSocket ingest heartbeat drops tenant scope
- **Where:** `server/api/ingestion.py:794`. The HTTP route passes `tenant_id` to `upsert_agent_heartbeat`, but the WebSocket route does not.
- **Plan:** Factor the piggyback handling into one function that both routes call.

> **Status: done in d0abcf6.** `ingestion._apply_piggyback_and_build_control` handles the
> piggybacked heartbeat, task results and pending tasks for both routes and passes `tenant_id` when the storage
> accepts it. The heartbeat IP fallback now uses `deps.extract_client_ip` (real IP behind nginx).

### F20 (P2): Runtime DDL in the request path
- **Where:** `fleet_repo.py:1098` runs `CREATE TABLE` / `ALTER TABLE agent_credentials` inside `register_agent_credential`,
  in parallel with migration `018_agent_credentials_and_batches_pg.sql`.
- **Plan:** Rely on migrations only, and fail readiness if the table is missing.

> **Status: done in d0abcf6.** The runtime `CREATE TABLE` / `ALTER TABLE` is gone.
> Migration 018 lacked the rotation columns that code added at runtime, so new migration
> `025_agent_credential_rotation_pg.sql` adds `previous_token_hash` / `previous_token_expires_at` with
> `ADD COLUMN IF NOT EXISTS` (a no-op on databases where an agent already registered). `/api/health/ready` returns
> 503 `agent_credentials: missing` until the table and columns exist (checked until it passes once).

---

## Architecture enhancements (agreed 2026-11-28)

These come after the core pipeline fixes. Each is sized for one chat and checked against the RAM budget above.

### E1: Self-healing on Compose (instead of Kubernetes for now)
- **Why not Kubernetes yet:** on one VM it can't survive the VM failing, k3s costs about 1 GB of RAM, and the
  single-owner pieces (ingest journal, outbox reconciler) would need re-testing. The existing
  `deploy/kubernetes/` manifests stay for when a second machine exists. Moving to k3s then is phase E8.
- **Plan:**
  1. Add an auto-heal watcher container. It restarts any container whose healthcheck reports `unhealthy`;
     `restart: unless-stopped` only restarts containers that exit.
  2. Give every service (including Kafka, MinIO, the scheduler and monitoring) a healthcheck, `mem_limit`,
     `restart` and log rotation.
  3. Add a systemd unit on the VM that runs `docker compose up -d` at boot with the agreed overlays.
  4. Add `scripts/ops/backup.sh` (nightly `pg_dump` plus ClickHouse `BACKUP` to off-host storage) and a restore runbook.
- **Accept when:** killing the backend process or making its health endpoint fail causes a restart within 60 s,
  and the stack comes back after a VM reboot.

> **Status: done in 16654ce + 43129d6.** `autoheal` (`willfarrell/autoheal:1.2.0`, 64 MiB, `network_mode: none`, read-only
> socket mount) restarts containers labelled `autoheal=true` when they turn unhealthy. It checks every 10 s and
> waits 120 s after its own start, and `autoheal.stop.timeout` matches each service's grace period. Every long-running
> service in the base, Kafka, SDS and monitoring files has a healthcheck, `mem_limit`, `restart` and json-file
> rotation. One-shot jobs (`kafka-init`, `minio-init`) use `restart: "no"` and `healthcheck: disable`. The backend
> healthcheck is now `/api/health/live` every 15 s with 3 retries, so a blocked event loop is restarted in about 60 s.
> A database outage fails readiness only, which raises an alert instead of a restart loop. PostgreSQL and ClickHouse
> `start_period` values were raised to 600 s and 300 s so crash recovery on the HDD is never interrupted. Also added:
> `deploy/systemd/insiedr.service` (boot), `insiedr-backup.{service,timer}` (03:00) with install steps in
> `deploy/systemd/README.md`, `scripts/ops/backup.sh` (`pg_dump -Fc` verified with `pg_restore --list`, ClickHouse
> `BACKUP DATABASE ... TO File('/backups/...')` through `deploy/clickhouse/backups.xml`, and config/keys, each
> keeping the newest `KEEP` copies), and the runbook `scripts/ops/restore.md`. Set `INSIEDR_BACKUP_DIR` in `.env`
> to a directory on another disk. Not run here: no Docker on the dev PC.

### E2: Monitoring with Prometheus and Grafana (about 1 GB)
- **Plan:**
  1. Add Prometheus (15-day retention, 30 s scrape interval) and Grafana to compose on an internal network.
     Grafana is published through nginx at `/grafana/`, behind the same SOC IP allow-list as the dashboard.
  2. Scrape the backend's `/internal/metrics`, ClickHouse's built-in Prometheus endpoint, plus `postgres_exporter`,
     `redis_exporter`, `node_exporter` (host RAM, disk I/O and HDD usage), cAdvisor (per-container RAM) and Kafka lag.
  3. Add dashboards for: ingest rate and ACK latency, Kafka consumer lag and paused partitions, outbox backlog,
     risk events per hour, container RAM against limits, and disk usage.
  4. Add alert rules for: container RAM above 90% of its limit, disk above 80%, outbox older than 5 min, any Kafka
     partition paused longer than 2 min, no telemetry from any agent for 15 min, and the nightly model job failing.
- **Accept when:** every panel shows data, and stopping ClickHouse fires an alert.

> **Status: done in 16654ce + 43129d6.** `docker-compose.monitoring.yml` adds Prometheus v3.1.0 (15 d / 5 GB retention, 30 s
> scrape), Grafana 11.4.0, node-exporter, a trimmed cAdvisor (CPU, memory and OOM metrics only), postgres-exporter
> (with `deploy/monitoring/postgres-exporter/queries.yaml` for outbox backlog, oldest-row age, quarantine rows, risk
> events per hour and agent last-seen), redis-exporter and blackbox-exporter (readiness and liveness probes). The
> monitoring network is internal and only nginx, backend and ClickHouse join it. ClickHouse :9363 is enabled by
> `deploy/clickhouse/prometheus.xml`, mounted by the overlay. nginx returns 404 for `/internal/` and proxies
> `/grafana/` behind `dashboard-allow.conf`. Grafana has anonymous access off, its admin password comes from
> `GRAFANA_ADMIN_PASSWORD` in `.env`, and its datasource and dashboards are provisioned from `deploy/monitoring/grafana/`
> ("InsiEDR Pipeline" and "InsiEDR Host and Containers"). Alerts are in `deploy/monitoring/prometheus/alerts.yml`.
> New additive metrics: `kafka_paused_partitions` and `kafka_paused_max_seconds`, plus
> `insiedr_event_query_duration_seconds{kind,backend}` (L2). Gaps: Kafka consumer lag isn't exported (F11).
> There is no Alertmanager, so alerts show in Prometheus and Grafana but notify nobody. The nightly-model-job alert
> waits for F3. Start with `docker compose -f docker-compose.yml [-f docker-compose.kafka.yml]
> -f docker-compose.monitoring.yml up -d`. Not run here: no Docker or promtool on the dev PC.

### E3: ClickHouse storage tuning
- **Plan:**
  1. **Duplicate removal:** move `collector_results` and `risk_events` to `ReplacingMergeTree`, with the event or payload
     ID in the sort key. Dashboard queries use `FINAL` or `argMax`. Migrate with a new table plus
     `INSERT SELECT` and a swap, never in place.
  2. **Partitioning:** keep **monthly** partitions in ClickHouse. With 30–60 PCs, daily partitions create many tiny files on the HDD.
     PostgreSQL already partitions daily (`004_table_partitioning.sql`). Add
     `ttl_only_drop_parts = 1` so expired months are dropped whole.
  3. **Compression:** `Delta` + `ZSTD` codecs on timestamps, `LowCardinality(String)` on hostname, username,
     collector, status and risk level, and `ZSTD(3)` on cold data.
  4. **Critical alerts view:** a materialized view from `telemetry_events` (where status is `critical` or priority is
     `critical`) into a `critical_alerts` table with 365-day retention, for alert history and analytics.
     Real-time alerting stays in the backend risk pipeline (F1).
  5. **Keep inserts batched:** keep the batcher limits (15,000 rows or 5 s) and verify ClickHouse sees fewer than 1 insert per second per table.
- **Accept when:** inserting a duplicate collapses after `OPTIMIZE ... FINAL`, compressed size drops (measure before and after),
  and a critical LSASS fixture appears in `critical_alerts`.
- **Progress (2026-11-28, with L2, commit 16ea3e2):** done for `telemetry_events` only, through ClickHouse
  migration `003_telemetry_events_time_order.sql`: monthly partitions kept plus `ttl_only_drop_parts = 1` (item 2);
  `Delta(8)` + `ZSTD(1)` on `event_time`, `ingested_at`, `ingest_time` and `ingest_seq` (item 3; `hostname`, `username`,
  `collector_name`, `status` and `event_action` were already `LowCardinality(String)`); the time-ordered projection,
  projected columns and hourly rollup described under L2. The `timestamp` key column keeps its codec (changing
  codecs on sort-key columns is avoided). **Remaining:** item 1 (`ReplacingMergeTree` with `FINAL`/`argMax` for
  `collector_results` and `risk_events`), item 3 for the other tables and `ZSTD(3)` on cold data, item 4
  (`critical_alerts` view), item 5 (verify fewer than 1 insert/s per table), and the before/after compressed-size
  measurement. `telemetry_events` stays `ReplacingMergeTree()`; reads drop replayed duplicates within a page.
  **Upgrade note:** ClickHouse 24.8+ refuses projections on `ReplacingMergeTree` unless the table sets
  `deduplicate_merge_projection_mode` (`'drop'` or `'rebuild'`); set it before upgrading past 24.3.

### E4: Unified retention policy
> **Status: done in a8e4aad (policy, maintenance, ClickHouse TTLs) and bc715ab (dashboard)**, except the cold
> column: the MinIO tier (E5) is **not active**, so data is deleted when its hot period ends and the cold/"delete
> after" columns are the target only (the dashboard says so). The single config block is
> `server/storage/retention_policy.py` (`RetentionPolicy.from_env()`, `INSIEDR_RETENTION_*` variables listed in
> `.env.example`; `INSIEDR_PAYLOAD_RETENTION_DAYS`/`INSIEDR_FEATURE_RETENTION_DAYS` remain aliases for raw payloads and
> features). Consumers: the PostgreSQL maintenance worker (L4), ClickHouse TTLs (`clickhouse_ttl_statements()`,
> mirrored by ClickHouse migration `004_retention_policy_ttl.sql` and checked by a test), the cold-tier rules
> (`clickhouse_tiering.TABLE_RULES`) and `GET /api/v1/system/health` → `retention` (policy rows, maintenance worker
> state, ClickHouse TTL actual vs expected), shown as the **Retention Policy** card on Storage & Pipeline Health.
> Mapping: raw payloads 14 d PostgreSQL / 30 d ClickHouse; telemetry 30 d / 90 d (`payload_json` 14 d in
> PostgreSQL); risk events, anomalies and model outputs 180 d, critical risk events and anomalies 365 d (PostgreSQL
> row deletes and ClickHouse `TTL ... , ... WHERE risk_level != 'critical'`); Model V3 daily scores
> (`endpoint_daily_model_scores`) 365 d; command audit log never deleted automatically.
> **Behaviour changes:** before, the maintenance worker deleted `risk_events`, `anomalies` and `model_outputs` with the
> payload cutoff (14 d in `.env.example`, 30 d by default), and `collector_results` with the payload cutoff; now
> 180/365 d and 30 d. ClickHouse `anomalies` drop from 365 d to 180 d for non-critical rows. Partition granularity adds
> slack: up to 7 more days in PostgreSQL (weekly partitions are dropped only once the whole week expired) and up to a
> month in ClickHouse (`ttl_only_drop_parts` on monthly partitions).
> **Deploy:** ClickHouse migration 004 runs at backend start; every statement is metadata-only (the runner sends
> `materialize_ttl_after_modify = 0` with each ALTER because of the file's `-- insiedr:settings` line), so it finishes
> in seconds and rewrites no parts. Check with
> `docker compose exec clickhouse clickhouse-client -q "SELECT name FROM insiedr_analytics.ch_schema_migrations"`.
> After changing a `*_CH_DAYS` value: `docker compose exec backend python scripts/apply_retention_ttls.py --dry-run`,
> then without `--dry-run`. **Rollback:** set the previous periods in `.env` and re-run that script (or apply the old
> `TTL` clauses from `clickhouse_schema.sql` with `SETTINGS materialize_ttl_after_modify = 0`);
> `ALTER TABLE <t> MODIFY SETTING ttl_only_drop_parts = 0` restores row-level TTL merges. If the E5 tiering DDL had been
> applied, run `configure_tiering` again after 004.

| Data | Hot (PostgreSQL / ClickHouse) | Cold (MinIO) | Delete |
|---|---|---|---|
| Raw encrypted payloads | 14 days in PostgreSQL, 30 days in ClickHouse | 90 days | after 90 days |
| Collector events / telemetry | 30 days in PostgreSQL, 90 days in ClickHouse | 1 year | after 1 year |
| Risk events, critical alerts | 180 days (365 for critical) | 3 years, immutable | after 3 years |
| Model V3 daily scores | 1 year | 3 years, as Parquet | after 3 years |
| Command audit log | 1 year | 3 years, immutable | never automatic |

- **Plan:** make the existing TTLs and maintenance worker match this table, read the values from one config block,
  and show the current settings on the dashboard's storage health page.

### E5: Automated cold storage, model output archive and immutable storage (MinIO, about 0.5 GB)
- **Plan:**
  1. Turn on the existing `docker-compose.sds.yml` overlay. Point MinIO's data at **a separate disk or NAS**, because
     MinIO on the same HDD gives no protection against disk failure.
  2. ClickHouse moves old data automatically with `TTL ... TO VOLUME 'cold'` (from `deploy/clickhouse/sds-storage.xml`).
  3. **Model output archive:** the nightly job writes each day's Model V3 results to
     `s3://insiedr-archive/model-v3/date=YYYY-MM-DD/*.parquet`. This replaces the vector database idea: Model V3 outputs
     scores and probabilities, not embeddings, so a vector database would cost 2–4 GB of RAM for no benefit.
  4. **Immutable storage:** create the audit and alert buckets with MinIO object lock in compliance mode, so archived
     evidence cannot be changed or deleted before its retention date.
- **Accept when:** data older than the hot period appears in MinIO, and deleting a locked object is refused.

### E6: Internal certificates and HTTPS for agents
- **Plan:**
  1. Let's Encrypt can't issue a certificate for the private IP `172.16.22.198`. Create an internal certificate
     authority (`scripts/ops/make_ca.sh`) and issue the nginx certificate with `172.16.22.198` in its SubjectAltName.
  2. Ship the CA certificate with the agent package and change agent configs from `http://...:5000` to `https://172.16.22.198`,
     with certificate checking on. Coordinate with the agent repo.
  3. Port 80 redirects to 443, except `/api/health/live`. Then set `INSIEDR_REQUIRE_HTTPS=true` (F8).
  4. Add a renewal reminder alert in Prometheus for 30 days before the certificate expires.
- **Accept when:** an agent ingests over HTTPS with certificate checking on, and plain HTTP is redirected.

### E7: Protobuf inside the server's Kafka records (optional)
- Agent-to-server traffic already uses protobuf. Inside the server, `kafka_buffer.py` re-encodes records as JSON. Switching
  them to protobuf saves CPU and space, but it is optional and low priority.

### E8: Kubernetes (k3s), only when a second machine is available
- Reuse `deploy/kubernetes/`. Before adding replicas, test that the outbox reconciler and the ingest journal behave correctly
  when two backend pods run at once.

## Phase L: fast live telemetry (dashboard ↔ middleware ↔ PostgreSQL / ClickHouse)

Owner priority (2026-11-28): logs must appear in the dashboard quickly and continuously, with the databases managed
efficiently on the 16 GB HDD host. The model is out of scope here.

### How the live log view works today
1. A batch is committed to PostgreSQL. The server bumps the tenant watermark and, after coalescing, sends
   `telemetry.available` on `/ws/soc`.
2. `useLiveEvents.ts` waits out a 1.5 s throttle, then **re-runs the full first-page search**
   (`POST /api/v1/events/search`).
3. With the default read backend `postgres`, `EventQueryService._search_postgres` runs:
   `collector_results LEFT JOIN raw_payloads`, filtered **and sorted** by
   `COALESCE(cr.collector_collected_at, rp.received_at)`, selecting the full `payload_json` of every row and then
   parsing each row in Python (`extract_soc_fields`, `extract_summary_preview`).

### Why it gets slow
- **The sort and time filter use an expression across a join**, so PostgreSQL can't use the
  `(collector_collected_at DESC, id DESC)` index or prune the weekly partitions. Every live refresh joins and sorts the
  whole time window.
- **Event-type filters use `LOWER(collector) LIKE '%term%'`**, and the process filter is a `LIKE` over the JSON
  cast to text. No index helps either.
- **Every request does extra round-trips:** two `information_schema` lookups (`_table_has_column`) and a watermark
  query to the database.
- **The 3 s response cache never hits in live mode**, because its key includes `snapshot_seq`, which changes with
  every commit. Each open dashboard re-runs the full query on every refresh.
- **The whole JSON payload is shipped and parsed** for every row, just to render a 1-line table row.
- **ClickHouse goes unused by the live view.** `telemetry_events` is sorted by
  `(agent_id, collector_name, timestamp, event_id)`, which is wrong for "latest events across the fleet", and the
  histogram and facets also hit PostgreSQL.
- **The GIN `jsonb_path_ops` index on `payload_json`** (`003`/`004`) costs a lot of write I/O on an HDD for a search
  path the UI barely uses.

### L1: Fast PostgreSQL live path (biggest win)
> **Status: done in 7ed56d6** (branch `perf/live-telemetry-l1`). Migration 023 (columns + `ingested_at`, a BEFORE
> INSERT trigger that keeps `event_time` non-NULL, the event_time index and a partial "pending backfill" index;
> `(tenant_id, ingest_seq)` already existed from 019), insert-time projection in `postgres_storage.py`
> (`server/storage/telemetry_projection.py`), join-free `_search_postgres`, `GET /api/v1/events/tail`,
> `scripts/backfill_collector_projection.py` and `tests/test_live_telemetry_l1.py`. Indexes are plain `CREATE INDEX`
> on the partitioned parent (blocks inserts while building; fine at lab scale); the backfill script prints
> per-partition `CONCURRENTLY` SQL for large tables. Until the backfill finishes, search orders by
> `COALESCE(event_time, collector_collected_at)` (correct, no index); the server re-checks once a minute.
> Event-type filters use the agent's real collector names (`filter_compiler.KNOWN_COLLECTOR_NAMES`); an unlisted
> new collector name is not matched until it is added. The table's detail fields are projected too (follow-up):
> `file_path varchar(1024)`, `dest_ip varchar(128)`, `file_hash varchar(128)`, `process_guid varchar(128)`,
> `usb_device_id varchar(256)`, so list rows keep showing them without reading `payload_json`.
> Benchmark (`scripts/bench/query_bench.py`, SQLite in-memory, 100k rows, 15 iterations): first page p95
> 317 ms before → 176 ms after, event-type filtered 109 ms, tail 4 ms. SQLite still sorts by an expression, so
> this mostly shows the removed join and JSON parsing. **PostgreSQL p95 is unmeasured** (no PostgreSQL in the
> dev environment); the 5-million-row acceptance check still has to be run on the VM or a scratch database.
- Migration `023_collector_results_projection_pg.sql`: add projected columns to `collector_results`. They are
  computed **once at insert time** in the storage write path, using the same `extract_soc_fields` logic:
  `event_time timestamptz NOT NULL` (the coalesced time), `username`, `severity smallint`, `event_action`,
  `process_name`, `summary_preview varchar(240)`.
  - Backfill in bounded batches (5,000 rows, paused between batches) so the HDD isn't saturated.
  - Add indexes `(tenant_id, event_time DESC, id DESC)` and `(tenant_id, ingest_seq)`, created per partition
    with `CONCURRENTLY` where possible.
- Rewrite `_search_postgres`:
  - Query **only `collector_results`** (no join) and **select only the projected columns**, never `payload_json`.
  - Event types become an exact `collector IN (...)` list.
  - Cache column presence once at startup instead of querying `information_schema` per request.
- Add **`GET /api/v1/events/tail?after_seq=N&limit=200`** using `WHERE tenant_id = ? AND ingest_seq > ? ORDER BY ingest_seq LIMIT ?`.
  It returns only new rows, plus the new watermark, read from the in-memory tracker rather than the database.
- **Accept when:** with 5 million seeded rows, a first page takes under 150 ms at p95 and a tail call under 50 ms
  at p95, and a new batch appears in the dashboard within 2 s.

### L2: Hot/cold query routing between PostgreSQL and ClickHouse
> **Status: done in 16ea3e2 (ClickHouse schema), e0ff7c9 (routing) and c1b7788 (dashboard)** (branch
> `perf/live-telemetry-l2`).
> **Replication path (verified):** the batch endpoint (`persist_batch` → `_store_batch`) and the legacy endpoint both
> call `HybridStorage.store_raw_payload` → `PostgresStorage.store_raw_payload`, which writes one `raw_payloads`
> outbox row per payload in the same transaction (`tenant_id`/`ingest_seq` as columns and as `_tenant_id`/
> `_ingest_seq` in the JSON). `ReplicationReconciler` claims it, `ClickHouseStorage.replicate_outbox_batch` rebuilds
> the rows through `store_raw_payload(_sink=...)` and inserts `telemetry_events` (plus collector/feature tables), then
> `_advance_replicated_watermarks` moves `soc_ingest_watermarks.replicated_seq`. The claim's `RETURNING` lacks the
> `tenant_id`/`ingest_seq` columns, but both readers fall back to the JSON fields, so nothing is lost. Gap fixed:
> ClickHouse derived `username`/`severity`/`summary_preview`/details with its own code (untruncated preview, no
> `event_time`); it now uses `telemetry_projection.project_collector_row` like PostgreSQL, and writes `event_time` and
> `ingested_at`. Without plaintext storage both stores project status/collector-derived fields only.
> **Schema:** see E3 progress. Projection `p_tenant_time (tenant_id, event_time, event_id)` instead of a new table:
> it needs no swap, dual write or startup copy, works per part before it is materialized, and leaves out
> `raw_payload_json`. The 002 hourly view reads `endpoint_events` (opt-in, not filled by default), so 003 adds
> `telemetry_events_hourly` + `mv_telemetry_events_hourly` with the histogram's filter columns; hours before
> `telemetry_rollup_state.valid_from` (the first full hour after the migration) are counted from raw rows.
> **Routing** (`server/services/telemetry_router.py`, `INSIEDR_TELEMETRY_READ_BACKEND=auto`): PostgreSQL for the
> tail, the live first page, searches that reach into the last `INSIEDR_HOT_WINDOW_MINUTES` (30) and everything while
> ClickHouse is down; ClickHouse for searches entirely older than the hot window and for payload-scope search;
> **hybrid** for histograms/facets longer than the hot window (ClickHouse counts up to `now - 30 min`, PostgreSQL the
> rest, added per bucket/value; facets merge each side's top 200 and set `meta.approximate` if a side was cut).
> ClickHouse is used only if it is connected **and** the tenant's replication frontier (oldest `event_time` among rows
> with `ingest_seq > replicated_seq`, read through the `(tenant_id, ingest_seq)` index, cached 3 s; unknown above
> `INSIEDR_CH_ROUTE_MAX_LAG_SEQ`=5000 sequences) is at or after the range end. A late upload of old events moves the
> frontier back, so those periods return to PostgreSQL until replicated. Otherwise, and when ClickHouse raises,
> PostgreSQL serves with strict limits (`INSIEDR_PG_FALLBACK_MAX_LIMIT`=100 rows, `INSIEDR_PG_FALLBACK_TIMEOUT_MS`=5000
> statement timeout, then HTTP 504). All of it runs inside the existing `query_scheduler` admission, and ClickHouse
> queries keep the workload's `max_execution_time`/`max_threads`.
> **Cursors:** a paginated query stays on the backend of its first page (the signed cursor already names it; ids and
> keysets differ between stores). If a ClickHouse-pinned query's backend fails, the next page returns 503 and the
> dashboard restarts from page 1; a first page falls back to PostgreSQL. Event detail picks the store from the id
> (integer = PostgreSQL, UUID = ClickHouse).
> **Meta and dashboard:** search, histogram and facets responses carry `meta.backend` (`postgres`/`clickhouse`/
> `hybrid`), `meta.replication_lag_seconds` (age of the oldest unreplicated row; null if unknown), `route_reason` and
> `fallback`. The toolbar shows badges such as "Rows PG", "Chart CH+PG", "Facets CH+PG" and "analytics delayed N s" when a
> ClickHouse-served part lags more than 30 s. L3 compatibility: live and `api_cache` keys include the routed backend.
> **Behaviour changes:** histograms now apply the severity filter on PostgreSQL too (it was ClickHouse-only) and
> PostgreSQL buckets are floored to the requested interval (a 15 m interval used to return 1 m buckets). With
> `auto`, live searches are unchanged (PostgreSQL); 24 h / 7 d timelines and facets become hybrid.
> **Tests:** `tests/test_hot_cold_routing_l2.py` (22). **Not run against a real ClickHouse or PostgreSQL** (none in
> the dev environment): ClickHouse is a recording fake/Mock, PostgreSQL is SQLite. Still to check on the VM: the
> migration on ClickHouse 24.3 (`ADD PROJECTION IF NOT EXISTS`, codec changes), that `EXPLAIN indexes = 1` picks
> `p_tenant_time` for the search, and PostgreSQL p95.
> **Deploy (SASTRA VM):**
> 1. `docker compose up -d --build` (since F17 the image builds the dashboard; no host build). Migration 003 runs when the backend connects to ClickHouse; every statement is
>    metadata-only and should finish in seconds. Check: `docker compose exec clickhouse clickhouse-client -q
>    "SELECT name FROM insiedr_analytics.ch_schema_migrations"` lists `003_telemetry_events_time_order.sql`.
> 2. Optional, when the HDD is quiet: build the projection for existing data one month at a time (each is a
>    background mutation that rewrites that month's parts, roughly the size of the projected columns):
>    `ALTER TABLE insiedr_analytics.telemetry_events MATERIALIZE PROJECTION p_tenant_time IN PARTITION 202611`
>    (repeat for older months; watch `SELECT * FROM system.mutations WHERE is_done = 0`). Until then old parts are read
>    from the main table, which is correct but slower. No hourly-rollup backfill is needed.
> 3. Routing: compose now defaults to `auto`. If `.env` on the VM sets `INSIEDR_TELEMETRY_READ_BACKEND=postgres`,
>    change it to `auto` (or delete the line) and run `docker compose up -d backend`. Roll back with `postgres`.
>    `GET /api/v1/events/watermark` shows `replicated_seq` vs `committed_seq`.
- The live tail and the last ~30 minutes come from **PostgreSQL** (authoritative and immediate). Longer historical
  ranges, histograms, facets and full-payload text search go to **ClickHouse** `telemetry_events`, once
  `replicated_seq` covers the range. Otherwise fall back to PostgreSQL with strict limits.
- Change `telemetry_events` to sort by `(tenant_id, event_time, event_id)`, or add a projection with that order.
  Give it the same projected columns, and use the existing hourly materialized view (`002_events_hourly_mv.sql`)
  for the histogram. Coordinate the schema change with E3.
- Verify that batch and legacy payloads both reach `telemetry_events` through the outbox.
- Show the replication lag in the response `meta`, and show "analytics delayed N s" in the dashboard when it
  exceeds 30 s.

### L3: Server-side caching and fan-out
> **Status: done in aaa25ad (backend) and aa51f87 (dashboard)** (branch `perf/live-telemetry-l3`).
> `server/services/live_query_cache.py`: in-process `SingleFlightCache` (thread-safe, LRU, expired entries swept on
> insert) for the live first page (a search with no cursor/snapshot whose range ends within 5 s of the server
> clock), the tail, and live histogram/facets. Keys: tenant, permissions, normalized filters, window length
> (search/aggregates) or `after_seq` + `limit` (tail), backend and storage; never the exact timestamps, which
> differ by milliseconds per dashboard (that, more than `snapshot_seq`, is why the old cache never hit).
> Concurrent identical requests wait on one query. Freshness: every `telemetry.available` bumps the tenant's
> announcement generation, and entries or in-flight queries started before it are not reused, so a dashboard
> reacting to a notification always gets a query that began after it. A cached page never passes the committed
> watermark (its snapshot was read before its query) and the tail's `last_seq` logic is unchanged. Shared pages get
> a `next_cursor` re-encoded for each requester's own time range. Cursor/snapshot pages and historical ranges keep
> the `api_cache` path. Responses carry `meta.cache` (`hit` / `miss` / `coalesced`).
> Watermarks: `LiveWatermarkCache` merges `watermark_tracker` (this process's commits, instant) with the last
> PostgreSQL read, refreshed every 3 s by a daemon thread for tenants read in the last 10 minutes; a cold or stale
> (older than 10 s) entry falls back to `read_tenant_watermark`. The tail reads memory only, as before.
> Metrics at `/internal/metrics`: `insiedr_live_cache_requests_total{cache,result}` (hit, miss = ran the query,
> coalesced, stale), `insiedr_live_cache_entries`, `insiedr_live_cache_evictions_total`,
> `insiedr_watermark_reads_total{source=memory|database|refresh}`.
> Dashboard: in live mode the histogram and facets refresh at most every 15 s (with one trailing refresh). Before,
> they did not follow live updates at all and refreshed only on `staleTime` + window focus or a filter change.
> **Memory bounds:** 64 entries per cache (`INSIEDR_LIVE_CACHE_MAX_ENTRIES`), 1,024 tenants for generations, 256 for
> watermarks. Rows are projected (no `payload_json`), roughly 1 KB each, so the worst case is about 16 MB for search
> (64 × 250 rows) plus 13 MB for tail (64 × 200); with a 1 s TTL the steady state is a few entries (well under 1 MB).
> **Benchmark** (`scripts/bench/query_bench.py --rows 100000 --clients 10 --refreshes 20`, SQLite in-memory, one
> connection behind a lock): with L3, 1.0 database query per refresh for both the first page and the tail, first
> page p95 143 ms, tail p95 6 ms, 0 rejections. Without the cache, the tail ran 10 queries per refresh (p95 26 ms) and
> the first page was rejected 160 of 200 times with `QueryBusyError` (HTTP 429) by the `fleet_historical_search`
> limit (concurrency 1, 0.2 s wait), leaving 2 queries per refresh and p95 287 ms for the requests that got through.
> **PostgreSQL numbers are unmeasured** (no PostgreSQL in the dev environment).
> **Deploy:** no migration and no new service. Optional settings in `.env.example` (`INSIEDR_LIVE_CACHE_SECONDS=1`,
> `INSIEDR_LIVE_AGGREGATE_CACHE_SECONDS=15`, `INSIEDR_LIVE_CACHE_MAX_ENTRIES=64`,
> `INSIEDR_WATERMARK_REFRESH_SECONDS=3`). Run `docker compose up -d --build` (since F17 the image builds the
> dashboard; no host build). The caches are per process; if the
> backend ever runs more than one uvicorn worker, each worker coalesces only its own requests.
- Single-flight plus a 1 s shared cache for the **live first page and tail per tenant and filter**, so 10 open
  dashboards cause one query instead of ten.
- Read watermarks from the in-memory `watermark_tracker`, refreshed from PostgreSQL in the background, not once per request.
- Rate-limit histogram and facet refreshes to once every 15 s in live mode.

### L4: Database management on the HDD
> **Status: done in a8e4aad** (with E4, F12 and F13; dashboard in bc715ab). Maintenance worker
> (`server/storage/maintenance.py`, hourly, 120 s budget, `INSIEDR_MAINTENANCE_ENABLED`):
> - **Retention drops whole weekly partitions** of `raw_payloads` (14 d) and `collector_results` (30 d), including
>   `*_old_data`, once a partition's upper bound is past the cutoff. There is no `DELETE` on these parents any more; only
>   stray rows in the `DEFAULT` partition are deleted in 5,000-row batches. Unpartitioned tables keep bounded batched
>   `DELETE`s (risk events, anomalies, model outputs, features, model scores).
> - **BRIN** `(event_time) WITH (pages_per_range = 32)` on each `collector_results` week that ended more than 7 days ago
>   (`<partition>_event_time_brin`). Plain `CREATE INDEX` on the partition: one sequential read, blocks writes to that
>   old partition only (late uploads wait at most the 300 s statement timeout; `lock_timeout` 1 s means it skips a busy
>   partition and retries next hour).
> - **Per-partition autovacuum**: current/future weeks get `vacuum_scale_factor 0.05`, `analyze 0.02`,
>   `vacuum_insert_scale_factor 0.05` (fresh statistics and visibility map for index-only scans); older weeks get
>   `0.2 / 0.1 / 0.5` and `autovacuum_vacuum_cost_delay = 10` (rare, throttled visits). `ALTER TABLE ... SET` takes
>   `SHARE UPDATE EXCLUSIVE`: reads and inserts continue. Only changed settings are written.
> - **`payload_json` for the hot window only** (E4, 14 d): weeks that ended before the window are walked in primary-key
>   order, `UPDATE ... SET payload_json = NULL` in 5,000-id batches with a pause, progress in `retention_progress`
>   (resumes after restarts; dropped partitions forget their cursor). With `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false` (the
>   default) the column is already NULL and no row is rewritten. Log Explorer rows use the projected columns (L1); the
>   details drawer shows no raw payload for PostgreSQL rows older than 14 days.
> - **GIN `payload_json` index dropped** by PostgreSQL migration `024_db_management_l4_pg.sql`
>   (`idx_collector_results_payload_json_part` on the partitioned table, `idx_collector_results_payload_json` from 003).
>   **Not gated on `auto` mode, on purpose:** `jsonb_path_ops` serves only `@>`, `@?` and `@@`, and no server query
>   uses them (payload search is `CAST(payload_json AS TEXT) LIKE`, guarded by a test). The index never sped up a
>   search in any mode; it only cost write I/O and disk. With `auto`, payload search runs on ClickHouse once
>   replication covers the range (L2); **PostgreSQL payload-search fallbacks stay slow** (a scan of the time-pruned weekly
>   partitions, capped at 100 rows / 5 s in auto mode, uncapped in `postgres` mode, as before).
> **Tests:** `tests/test_db_management_l4.py` (38: F12, F13, E4, L4, migrations well formed). **Not run against a real
> PostgreSQL or ClickHouse** (none in the dev environment): PostgreSQL is SQLite or a scripted fake connection,
> ClickHouse a Mock. Still to check on the VM: migration 024's lock wait, the BRIN build time per partition, that
> ClickHouse 24.3 accepts the two-rule `TTL ... WHERE` on `risk_events`/`anomalies`, and that `system.tables` shows the
> new TTLs.
> **Deploy (SASTRA VM):**
> 1. `docker compose up -d --build` (since F17 the image builds the dashboard; no host build). PostgreSQL migration 024 runs at backend start: `DROP INDEX` on the partitioned
>    index takes `ACCESS EXCLUSIVE` on `collector_results` and all its partitions until commit; the drop itself only
>    unlinks files (well under a second), but it must wait for running queries on the table. `lock_timeout = 5s`
>    makes it fail fast instead of blocking ingest behind a long query; the backend then fails its startup migration
>    and Compose restarts it, which retries. To avoid that, apply it in a quiet minute first:
>    `docker compose exec db psql -U insiedr -d insiedr_db -c "SET lock_timeout='5s'; DROP INDEX IF EXISTS idx_collector_results_payload_json_part; DROP INDEX IF EXISTS idx_collector_results_payload_json;"`
>    (the migration's `IF EXISTS` then does nothing). ClickHouse migration 004: see E4 (metadata-only, seconds).
> 2. The first maintenance run after deploy does the one-off catch-up within its 120 s budget per hour: drops
>    partitions that only the old row-delete path was trimming, BRIN on older weeks one by one, and autovacuum settings.
>    To run it at a chosen time instead: `docker compose exec backend python scripts/retention_cleanup.py --max-run-seconds 600`
>    (repeat until `status` is `ok`). Check `SELECT status, finished_at, details_json FROM maintenance_runs;`.
> 3. Optional, to return the GIN index's disk space to the OS sooner: nothing to do (dropping an index frees its files
>    immediately). Space freed by `payload_json = NULL` is reused by new rows after autovacuum; it shrinks on disk only
>    when the partition is dropped at 30 days.
> **Rollback:** code: redeploy the previous image (the old maintenance worker ignores `retention_progress` and the BRIN
> indexes). GIN index (only if a feature needs JSON containment): build it per partition with
> `CREATE INDEX CONCURRENTLY <partition>_payload_json_gin ON <partition> USING gin (payload_json jsonb_path_ops);`
> for each partition, then `CREATE INDEX idx_collector_results_payload_json_part ON ONLY collector_results USING gin
> (payload_json jsonb_path_ops);` and `ALTER INDEX idx_collector_results_payload_json_part ATTACH PARTITION
> <partition>_payload_json_gin;` for each (no long write lock). BRIN: `DROP INDEX CONCURRENTLY <partition>_event_time_brin;`.
> Autovacuum: `ALTER TABLE <partition> RESET (autovacuum_vacuum_scale_factor, autovacuum_analyze_scale_factor,
> autovacuum_vacuum_insert_scale_factor, autovacuum_vacuum_cost_delay);`. NULLed `payload_json` values cannot be
> restored from PostgreSQL (ClickHouse keeps `payload_json` for 90 days when plaintext storage is on).
- PostgreSQL:
  - Retention drops whole weekly partitions instead of running `DELETE`.
  - Add BRIN indexes on `event_time` for partitions older than 7 days.
  - Tune autovacuum per partition.
  - **Drop the GIN `payload_json` index** once payload search runs on ClickHouse (L2).
  - Keep `payload_json` in PostgreSQL for the hot window only (E4).
- ClickHouse: carried out together with E3 and E4 (duplicate removal, codecs, monthly partitions with
  `ttl_only_drop_parts`).
- Together with F12 (risk events written to PostgreSQL first, through the outbox) and F13 (reconciler quarantine).

### L5: Dashboard live tail
> **Status: done in f3cde61**. `useLiveTail` (in `useEventQuery.ts`) merges `/events/tail` rows into the first
> page of the infinite query; `useLiveEvents` uses it on `telemetry.available` when auto-apply is allowed and
> falls back to the full refresh on `has_more`, an error, more than one loaded page, oldest-first sort or more than
> 2,000 rows. `EventTable` was already virtualized (`@tanstack/react-virtual`). The toolbar shows query time and
> ingest lag. `fetchEventsTail` + `EventTailResponseSchema` added; tests in `liveTail.test.tsx` and
> `useLiveEvents.test.tsx`. The 2 s end-to-end check needs the running stack.
>
> **Deploy steps for L1 + L5 (SASTRA VM):**
> 1. ~~Build the dashboard on the host~~ (since F17 the image builds the dashboard; this step is no longer needed).
> 2. `docker compose up -d --build`. Migration 023 runs at backend startup. Adding the columns is metadata-only,
>    but the two `CREATE INDEX` statements on the partitioned parent block inserts into `collector_results` while
>    they build (seconds to minutes at lab scale). For a much larger table, first run
>    `docker compose exec backend python scripts/backfill_collector_projection.py --print-concurrent-index-sql`
>    and apply the printed SQL with psql before step 2.
> 3. Backfill old rows (resumable; 5,000-row batches with a pause; safe while ingesting):
>    `docker compose exec backend python scripts/backfill_collector_projection.py --status`, then
>    `docker compose exec backend python scripts/backfill_collector_projection.py`
>    (gentler on the HDD: `--batch-size 2000 --sleep 1.0`). Search switches to the indexed path by itself
>    within a minute of the backfill finishing.
- Live mode calls `/events/tail?after_seq=<last>` on each `telemetry.available` and **prepends** the new rows,
  instead of refetching the page.
  - Keep the existing "N new events" pill when the user has scrolled away or opened a row.
  - Cap the in-memory list at about 2,000 rows.
  - Use a virtualized table if `EventTable` isn't virtualized already.
- The details drawer keeps loading the full payload lazily from `/api/v1/events/{id}`.
- Show the query time and data lag in the toolbar.

### L6: Benchmarks and monitoring
- Add `scripts/bench/seed_telemetry.py` (seeds about 5 million rows into PostgreSQL and ClickHouse in batches) and
  `scripts/bench/query_bench.py`, which reports p50/p95 for the first page, tail, histogram and facets. Record
  the before and after numbers in this document.
- Export query latency and live lag as Prometheus metrics (used by E2).

**Order:** L1 + L5 (one session) → L3 → L2 (with E3) → L4 (with E4, F12, F13) → L6 alongside each step.

## Phase X: smooth export (dashboard and research datasets)

Owner priority (2026-11-28): logs must export reliably and smoothly from the dashboard. Researchers also pull
CSV/XLSX/NDJSON datasets with scripts, so existing export URLs keep working.

> **Status: done in 3504bd3 (backend) and 7f87ede (dashboard)** (branch `perf/smooth-export-x1`, not pushed or
> merged). `tests/test_smooth_export_x1.py` (12) passed together with the existing export tests (97 passed; the only
> failure was the known `test_dashboard_serving`, because dist isn't built). **Not run after the final dashboard
> edits** (on the owner's instruction): the full backend suite, `npm run lint`, `npm run build` and vitest. The last
> lint run, before `formatBytes` moved to `exportFormat.ts`, reported one fast-refresh error, which that move
> addresses. The last vitest run, before the locale fix in `ExportMenu.test.tsx`, had 38 of 39 tests passing; the
> failure was a locale-dependent assertion that the fix addresses. No real PostgreSQL or ClickHouse was used
> (SQLite plus a fake ClickHouse).

### What was slow or broken
- **The dashboard export job could not write its file on the VM.** `/api/v1/exports` wrote to `Path("exports")` =
  `/app/exports` unless `INSIEDR_EXPORTS_DIR` was set, and compose sets neither that nor a volume. The backend's root
  filesystem is read-only, so `mkdir` raised in the job thread before any status update: the job stayed `pending`
  and the toolbar showed "Exporting…" forever.
- **One raw thread per job, no limit**, with `max_rows` up to 200k and no cleanup: files were never deleted, there
  was no cancel, no list of recent exports, and a failure set `failed` without a notification. Progress was not
  reported (`row_count` was only written at the end).
- **The job paged through `search_events` 250 rows at a time** (route decision, cache key, watermark and admission
  per page; 800 queries for 200k rows). In `auto` mode a cold range that replication didn't cover fell back to
  PostgreSQL's strict 100-row / 5 s limits *per page*.
- **The legacy `/api/export/logs*` URLs** used `storage.list_logs` with `OFFSET` pagination (quadratic) joined with
  `raw_payloads` and read `payload_json` per row. On PostgreSQL that is NULL after 14 days (L4), so the column fell
  back to the summary or the encrypted envelope. There was no ClickHouse route, and with no `start_time` they scanned
  all time.
- **XLSX** (training dataset, features, keystrokes) built a styled in-memory openpyxl workbook (50k-row cap for the
  training dataset: hundreds of MB for a few thousand cells per row). openpyxl's temp files go to `/tmp`, which is a
  64 MB RAM tmpfs that counts against the 1.8 GB limit. Bytes were returned only after the whole workbook was built,
  so a slow build could pass nginx's 300 s `proxy_read_timeout` before the first byte.
- **Downloads went through `GZipMiddleware`**: no `Content-Length`, so no resume.
- The streaming CSV/NDJSON endpoints themselves were fine for nginx: bytes flow every chunk and
  `proxy_max_temp_file_size 0` means nginx does not spool them.

### What changed
- **`server/services/export_engine.py`**: exports call `EventQueryService`'s own `_search_postgres` /
  `_search_clickhouse` with the compiled Log Explorer plan, so rows, projected fields, severity and order match the
  explorer for the same filters. Rows come in 5,000-row keyset chunks (`INSIEDR_EXPORT_CHUNK_ROWS`), using L1's
  projected columns only, never `raw_payloads`, and nothing larger than one chunk is held in memory.
  - Routing: rows inside the hot window come from PostgreSQL. Older rows come from ClickHouse when it is connected and
    `replication_status().covers()` the range, otherwise from PostgreSQL with the export limits, not the strict
    fallback. `INSIEDR_TELEMETRY_READ_BACKEND=postgres|clickhouse` forces one store. If ClickHouse fails before a
    segment has produced rows, that segment moves to PostgreSQL.
  - Each chunk is admitted as `query_scheduler` `export_job` (concurrency 1, ClickHouse `max_execution_time` 30 s,
    `max_threads` 1, PostgreSQL `statement_timeout` 30 s per chunk). A busy slot is retried for up to
    `INSIEDR_EXPORT_ADMIT_WAIT_SECONDS` (120) and the slot is released between chunks, so exports never hold a slot
    for minutes.
  - The export pins the committed `ingest_seq` at its start (consistent file).
  - The PostgreSQL keyset uses the row's raw `event_time` (new optional `keyset_out` on `_search_postgres`). The
    item's millisecond ISO string would skip rows sharing a millisecond. Log Explorer's cursor still has that
    pre-existing limitation; follow-up.
  - Payloads are fetched only with `include_payload`, one query per chunk: PostgreSQL `payload_json` for rows inside
    `payload_json_pg_days` (14), and ClickHouse `raw_payload_json` for older rows, matched by
    `(payload_id, collector_name)` in a time-bounded lookup. Rows from ClickHouse segments are matched by `event_id`.
  - Export directory: `INSIEDR_EXPORTS_DIR`, else `/app/data/exports`, else `<INSIEDR_DLQ_DIR>/exports` (the existing
    writable bind mount; DLQ replay only globs its top level), else the temp dir. Free-space guard
    `INSIEDR_EXPORT_MIN_FREE_MB` (1024). openpyxl spill files go to the same directory.
- **`/api/v1/exports`** (same URLs; new fields are additive):
  - `format` can be `csv`, `ndjson` or `xlsx`, plus an `include_payload` option; `max_rows` is limited by
    `INSIEDR_MAX_EXPORT_RECORDS` (2M).
  - XLSX is capped at `INSIEDR_EXPORT_XLSX_MAX_ROWS` (200,000; Excel's own limit is 1,048,576). The create response
    and the finished job carry a notice suggesting CSV/NDJSON.
  - Jobs write `export_<id>.<ext>.part`, rename it on success, and write `row_count` progress every 2 s.
  - They run **one at a time on a dedicated `TaskWorker`** (same class, its own in-process queue). The shared worker
    thread also runs F1 risk evaluation, which a long export would delay. `soc_exports` stays the durable record:
    the worker starts with the first export request, fails jobs interrupted by a restart and re-queues pending ones.
  - New `GET /api/v1/exports` (recent jobs) and `DELETE /api/v1/exports/{id}` (cancel at the next chunk, or delete
    the file).
  - TTL cleanup every 5 minutes (`INSIEDR_EXPORT_TTL_HOURS`, 24): files are deleted, the status becomes `expired` and
    downloads return 410. Stray `.part` and spill files are swept too.
  - `export.completed` is sent for both success and failure.
  - Downloads stream from the file with `Content-Length` and single-range `Range` (206/416), with
    `Content-Encoding: identity` so gzip skips them.
  - No migration: options and results live in `filters_json` (`{"version": 2, ...}`); old rows still read.
  - Metrics `export_jobs_completed_total`, `export_jobs_failed_total` and `export_rows_total` on `/internal/metrics`.
- **Legacy `/api/export/logs*`** (and `/api/v1/export/logs*`): with SQL storage they use the engine. The CSV header
  is unchanged; the `payload_json` column is filled (`include_payload=false` turns that off). The NDJSON rows keep the
  `id` / `collected_at` / `agent_id` / `username` / `collector` aliases. `collector=` is an exact collector match.
  Storage without SQL keeps the old loop.
- **Training-dataset XLSX**: a write-only workbook saved to a spill file, streamed with `Content-Length`, then
  deleted. The 50k cap and the sheet layout are unchanged; data rows lose zebra striping and borders, and headers
  keep their style.
- **Dashboard**: the toolbar's "Export CSV" button became an **Export** menu (`ExportMenu.tsx`). It offers format,
  max rows (10k / 100k / 1M, with the XLSX cap shown) and raw payloads, and uses the current filters, search and
  window. A status chip shows "Exporting… N rows", the download link or "Export failed". The menu lists recent
  exports with download, cancel and delete, plus error messages and notices. The list polls every 2 s while a job is
  active and refreshes on `export.completed`.

### Behaviour changes
- Legacy log export without `start_time` now covers the last 90 days (`MAX_SEARCH_WINDOW_DAYS`); wider ranges are
  clamped, not rejected. Rows older than both stores' retention were not there anyway.
- Legacy log CSV/NDJSON rows are Log Explorer's projected rows: `collected_at` is `event_time`, and `payload_json`
  is the stored payload. It no longer falls back to the encrypted envelope; with plaintext payload storage off it
  falls back to the summary.
- Async export CSV gains `file_hash`, `process_guid`, `usb_device_id` and `payload_id` after the original 14 columns
  (plus `payload_json` when requested). NDJSON objects use the same keys plus `payload`.
- Exports exclude rows that arrive after the job starts.

### Benchmark (`scripts/bench/export_bench.py`, SQLite in memory, Windows dev machine)
Measured at **20,000 rows** only; the 200,000-row run was stopped before it finished, so there are no 200k numbers.
Peak = `tracemalloc` peak of Python allocations.

| Variant | Time | Rows/s | Peak Python memory | File |
| --- | --- | --- | --- | --- |
| Before: job loop (250-row `search_events` pages), CSV | 4.41 s | 4,537 | 22.0 MB | 2.9 MB |
| Engine CSV | 1.07 s | 18,609 | 18.2 MB | 3.2 MB |
| Engine NDJSON | 1.13 s | 17,667 | 15.8 MB | 8.5 MB |
| Engine CSV with payloads | 1.23 s | 16,293 | 19.6 MB | 4.0 MB |
| Engine XLSX (write-only) | 9.39 s | 2,129 | 13.8 MB | 1.5 MB |

The peak is set by one 5,000-row chunk, not by the export size. At 20k rows that is not shown yet; the 200k run
would show it. XLSX is CPU-bound in openpyxl (about 2k rows/s here, so roughly 1.5 min for the 200k cap); it runs
as a background job. PostgreSQL and ClickHouse numbers are unmeasured.

### Deploy (SASTRA VM)
1. Rebuild the dashboard on the host (`cd frontend && npm ci && npm run build && cd ..`), then
   `docker compose up -d --build backend`. There is no migration.
2. Recommended (E1/E2 own compose): give exports their own volume, e.g. a bind `./data/exports:/app/data/exports`
   owned by UID 10001 (`sudo install -d -o 10001 -g 10001 data/exports`), and set
   `INSIEDR_EXPORTS_DIR: /app/data/exports`. Without it, exports go to `/app/data/dlq/exports` on the existing DLQ
   volume, which works but shares that volume's space.
3. Optional settings: `INSIEDR_EXPORT_TTL_HOURS`, `INSIEDR_EXPORT_XLSX_MAX_ROWS`, `INSIEDR_EXPORT_CHUNK_ROWS`,
   `INSIEDR_EXPORT_MIN_FREE_MB`, `INSIEDR_EXPORT_ADMIT_WAIT_SECONDS`, `INSIEDR_MAX_EXPORT_RECORDS`.
4. Check: start a 24 h CSV export from Log Explorer. The chip should count rows, then offer the download.
   `curl -sI -H 'Range: bytes=0-99' https://<host>/api/v1/exports/<id>/download` should return 206 with
   `Content-Range`.
5. Rollback: redeploy the previous image. Old code ignores the new `filters_json` keys; files under the export
   directory can be deleted.

## Phase M: model integration layer (server side only)

Goal: dropping a new model folder into the deployment (or pointing `INSIEDR_MODEL_DIR` at one) should connect it
to telemetry, storage and the dashboard **without server code changes**. The server never imports model code. It
prepares inputs, runs the model in isolation, validates outputs, stores them and displays them.

### M1: Model package contract (`docs/MODEL_INTEGRATION_CONTRACT.md` + `model.json`)
> **Status: M1 done in a2680be** (branch `feat/model-integration-m1`): contract doc, `server/models/model_manifest.schema.json`, `server/models/manifest.py`, `server/models/outputs.py` and `model/model.json` for Model V3.
- Define what every model folder must contain:
  - `model.json`, a manifest: `name`, `version`, `contract_version`, `entrypoint` (for example `predict.py`),
    `cadence` (`daily` or `per_batch`), `input_schema` (feature names, types, units, required/optional), `output_schema`
    (score fields with their ranges, class list), `min_history_days`, `python` / `requirements`, and `max_runtime_seconds`.
  - A CLI contract: `<entrypoint> --features X.csv --metadata metadata.csv --output DIR --as-of YYYY-MM-DD`.
    It writes `predictions.csv` (one row per agent and day) and `summary.json`. This generalises today's
    `model/predict.py` contract, so Model V3 still fits it.
  - Optional `PACKAGE_MANIFEST.json` (sha256 per file), which the server checks before running.
- Add an adapter manifest for the current Model V3 folder so it keeps working unchanged.

### M2: Model registry and loader (`server/models/registry.py`)
> **Status: M2 done in 98344af**: registry, migration `022_model_registry_pg.sql`, startup discovery, `GET /api/v1/models` and `/api/v1/models/active`. The `ml_worker.py` / `ml_cache.py` constants are not replaced yet (TODOs point to M4/M5).
- On startup and on demand, discover the folder at `INSIEDR_MODEL_DIR` (default `/app/model`). Validate `model.json`
  and file hashes, and record the model in a new `model_registry` table (name, version, hash, status, last run).
- Expose `GET /api/v1/models` and `GET /api/v1/models/active` for the dashboard. On a validation failure,
  record `status = invalid` with the reason; never crash the server.
- Replace the hard-coded Model V3 references (`server/risk/ml_worker.py` paths, `daily_adapter.SCHEMA_PATH`, the class
  list and thresholds in `ml_cache.py`) with values read from the manifest.

### M3: Feature feed (server-side data preparation)
- Build the per-agent daily feature producer: aggregate `collector_results` into
  `endpoint_daily_feature_rollups` according to the manifest's `input_schema`. Missing sensors stay NULL and mark the
  row incomplete; they are never written as zero.
- Per-batch models get features from `extract_features_from_payload` instead (same manifest mapping).
- Run it nightly at 00:30 UTC through the scheduler (E1), reading in date-bounded chunks because of the HDD.

### M4: Runner (isolated execution)
- Generalise `ModelV3Worker` into `ModelRunner`, which calls the manifest's entrypoint as a subprocess with a
  timeout, an output directory under `/tmp` and thread-count environment variables.
- Packaging: a `model-worker` image built from the model folder's `requirements` (keeps torch and xgboost out of
  the API image), started by the scheduler at 01:00 UTC with a 2 GB limit. It runs only at night (see the RAM budget).
- Use a writer Redis client with normal timeouts (fixes the 20 ms timeout issue noted in F3).

### M5: Output storage and the risk hook
- Validate outputs against `output_schema` and store them in the existing `endpoint_daily_model_scores` table (add
  `model_name` and `model_version` columns), plus ClickHouse `model_outputs`, plus a Parquet archive in MinIO (E5).
- Generalise `get_cached_ml_detector` to read whichever model is active. The detector name, score scaling and
  anomaly thresholds come from the manifest, so `RiskAggregator` uses a new model without code changes.
- Shadow mode: a new model can run with `is_shadow=true` so it is stored and displayed but does not change risk
  scores until it is promoted.

### M6: Dashboard
- Add a model status card (active model, version, last run, rows scored, abstained, errors) on the system health
  page, using `/api/v1/models/active`.
- The detections page reads class names and score labels from the manifest instead of the hard-coded Model V3
  scenarios. Show `shadow` or `active` next to each model score.

### M7: Contract tests
> **Status: M7 done in 8ba6107**: `tests/fixtures/stub_model/` and `tests/test_model_registry.py` (discovery, V3 manifest, API, stub run and output validation). The feature export, storage and risk-detector steps are covered when M3 to M5 land.
- Add a tiny stub model folder under `tests/fixtures/stub_model/` (a few lines of Python, no ML libraries) that
  follows the contract. Tests prove: discovery → feature export → run → validation → storage → risk detector →
  `/api/v1/models/active`. A malformed manifest must be rejected cleanly.
- **Accept when:** replacing the stub with another folder that has the same contract needs zero server code changes.

### Not recommended for this server

| Suggestion | Reason |
|---|---|
| Elasticsearch | Does the same job as ClickHouse (log search). Needs 2–4 GB or more of Java memory and is hard on an HDD. |
| Apache Spark / Flink | Built for clusters and large data. At 30–60 PCs, ClickHouse and the Kafka consumer are faster and use far less memory. Use Spark only for offline training on another machine. |
| Vector database for model output | Model V3 has no embeddings. Parquet files in MinIO cover the cold-storage need (E5). |
| Extra load balancer | The backend runs one process by design (single journal owner). nginx already handles proxying and TLS. |

---

## Execution order (one chat each)

**Phase A: make the pipeline score logs (do first)**
1. **F1 + F16**: score the batch route through a queued risk job, and publish live risk updates
2. **F2 + F14**: fix the critical-collector and username contract (coordinate with the agent repo)
3. ~~F4~~: deferred by owner
4. ~~**F12 + F13**~~: make risk persistence authoritative and harden the reconciler (done with L4)

**Phase L: fast live telemetry (owner priority, 2026-11-28; runs next)**
- **L1 + L5**: projected columns, join-free search, `/events/tail`, dashboard prepend-tail
- **L3**: shared cache and single-flight
- **L2 + E3**: hot/cold routing and the ClickHouse schema
- ~~**L4 + E4 + F12 + F13**~~: database management and retention (done: d3136f3, a8e4aad, bc715ab)
- **L6**: benchmarks, run alongside each step

**Phase B: one dashboard and a safe edge**
5. ~~**F6**~~: remove roles and login, one dashboard for everyone, nginx IP allow-list, action confirmations (done: 9cdc46f, 5686813, fcc396c)
6. **F5 + F9** (~~F7~~ done with F6): fix the identity takeover and batch freshness
7. **E6 + F8**: internal CA, HTTPS for agents, port 80 redirect and security headers

**Phase C: reliability and operations**
8. **F10 + F11**: harden the event loop and Kafka
9. ~~**E1 + F17**~~: auto-heal, healthchecks, boot unit, backups and compose cleanup (done: 16654ce + 43129d6)
10. ~~**E2**~~: Prometheus and Grafana (done: 16654ce + 43129d6)

**Phase D: model and storage**
11. **Phase M (M1–M7)**: model integration layer, server side only. Split into M1+M2+M7, then M3+M4, then M5+M6.
12. **E3 + E4**: ClickHouse tuning, critical alerts view and the unified retention policy
13. **E5**: MinIO cold storage, model output archive and immutable buckets

**Phase E: hygiene**
14. **F15, F19, F20, F18, E7**: route fix, WebSocket tenant, migrations only, docs update, optional protobuf in Kafka

Before each chat, run `python -m pytest tests/ -v` to record a baseline. After each fix, add the listed acceptance
test and update the RAM budget table if a service was added.
