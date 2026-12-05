# InsiEDR Server and Agent: Complete Handover

Status as of 5 December 2026. Written so that another engineer or AI agent can continue the work without the earlier conversations. It contains no secret values: wherever a key, token or password is needed, it says where to find it.

## 1. How to use this document

- Read sections 2 to 4 first: what the system is, where everything is, and the exact state today.
- Section 10 is the prioritised list of what to do next. Section 11 is the step-by-step pilot install on a lab PC, which is the current blocker.
- Sections 5 to 9 are the history: what was built, what was fixed, what failed and why. Use them to avoid repeating mistakes.
- Section 13 lists the owner's decisions. Do not reverse them without asking.
- Section 14 lists the safety rules that every agent working on this project followed. Keep following them.

## 2. What the system is

InsiEDR is an insider-threat endpoint detection and response (EDR) system for a campus computer lab (SASTRA). Windows lab PCs run an agent that collects user activity. The agent sends it to a central server, which stores it, shows it in a web dashboard and exports it as training data for a separate ML team.

### 2.1 Components

| Component | Technology | Repository |
|---|---|---|
| Agent | Rust Windows service (`insiedr-service.exe`), plus helpers (broker, watchdog, updater) | `soms36-DefSec/InsiEDR_agent` on GitHub, local copy `C:\Users\somes.KAUSHIK\Documents\InsiEDR_Agent` |
| Server API | Python FastAPI (`server/`), uvicorn | `soms36-DefSec/InsiEDR_Server`, local copy `C:\Users\somes.KAUSHIK\Documents\InsiEDR_Server` |
| Main database | PostgreSQL 16 (authoritative store) | same server repo, Docker Compose service `db` |
| Analytics store | ClickHouse 24.3 (copy for fast and long-range queries, filled through a transactional outbox) | Compose service `clickhouse` |
| Cache and live notifications | Redis 7 | Compose service `redis` |
| Dashboard | React 19 + TypeScript + Vite (`frontend/`), built into the backend image | same server repo |
| Edge | nginx (ports 80 and 443) | Compose service `nginx` |
| Self-healing | `autoheal` container restarts unhealthy containers | Compose service `autoheal` |

Both repositories use the `main` branch only. The owner asked for no other branches.

### 2.2 How a log travels (data flow)

1. The agent's collectors watch activity on the PC (processes, files, USB, network, DNS, logons, printing, clipboard, WMI, browser history and more).
2. Every 3 minutes (180 s) the agent seals a "window summary" batch, plus individual events with their real times.
3. The batch is serialised as protobuf, compressed with zstd, encrypted with AES-256-GCM (shared key, `key_id` `default`, fixed AAD `insiedr.agent.telemetry.v2`) and saved in the agent's local SQLite spool.
4. The agent sends the exact saved bytes to `POST /api/v1/ingest/batch` with its own agent token (`Authorization: Bearer ...`). A heartbeat rides along in the batch.
5. The server authenticates the agent, decrypts, validates, screens event times, stores the batch in PostgreSQL in one transaction (raw encrypted envelope, collector rows, features, outbox row) and answers 202. Only then does the agent delete its copy.
6. The reconciler copies new rows from the PostgreSQL outbox to ClickHouse.
7. The dashboard Log Explorer reads recent data from PostgreSQL and older data from ClickHouse (`INSIEDR_TELEMETRY_READ_BACKEND=auto`), with a live tail over a WebSocket (`/ws/soc`).
8. The ML team downloads training data from `/api/v1/export/training-dataset.csv` or `.json`, and the Log Explorer offers CSV, NDJSON and XLSX export jobs.

### 2.3 Server answers and what the agent does

| Server answer | Meaning | Agent behaviour |
|---|---|---|
| 202 | Stored (or duplicate, `duplicate: true`) | Deletes its copy |
| 429 or 503 | Busy or temporarily unable (includes "cannot decrypt" since 4 Dec) | Keeps the batch and waits for `retry_after_ms` (capped at 120 s) |
| 401 or 403 | Not recognised | Keeps the batch, tries to re-enroll with the enrollment token |
| 400, 409, 413, 415, 422 | Permanently bad | Quarantines the batch (never resent). Nothing in the agent retries quarantined batches |
| No answer or 500 | Network or server error | Keeps the batch, retries with backoff |

## 3. Where everything is

### 3.1 The server VM

- Address: `172.16.22.198` (campus LAN; this PC reaches it over a VPN, adapter "Ethernet 3", local address 10.0.0.1).
- Hostname `meity`. 12 CPU cores, 16 GB RAM, about 448 GB free on a slow mechanical HDD.
- Login: user `sastra` with an SSH key that is set up on this PC (`ssh -o BatchMode=yes sastra@172.16.22.198`). Never type the password; key login only. The `sastra` user is in the `docker` and `sudo` groups.
- Project folder `~/InsiEDR_Server`, Docker Compose project `insiedr_server`, file `docker-compose.yml` only (overlays for Kafka, monitoring and SDS exist but are not used).
- Server secrets: `~/InsiEDR_Server/.env` (chmod 600). Never print it; check values by name and length only.
- Enrollment token for new agents: `~/insiedr-secrets/enrollment_token` (added 5 Dec).
- Backups: `~/insiedr-backups/` (PostgreSQL dumps such as `pre-deploy-20261202-1743.dump` and `pre-phase1-20261205T024408Z.dump`, copies of `.env`, and `env-phase1-new-20261205T035516Z` holding the unapplied new secrets from the failed rotation).
- Old image tags kept for rollback: `insiedr_server-backend:pre-deploy`, `:new`, `:before-dark`, `:ui`.
- Old isolated test stack: folder `~/insiedr-e2e`, compose project `insiedr_e2e`, image `insiedr_e2e-backend:latest`. Not running. Can be removed.

### 3.2 This development PC

- Windows 11, 8 threads, 16 GB RAM, no Docker and no WSL (Docker was not installed in the end), not an administrator account.
- Application Control blocks some unsigned files: local Rust builds, `mypy`, a pandas DLL, and the downloaded unsigned agent package (it vanished after download). Agent builds therefore come only from agent CI, and the pilot uses a lab PC.
- Python test environment: `C:\Users\somes.KAUSHIK\.venvs\insiedr-server` (Python 3.14, server requirements and test tools). An earlier environment in the temp folder was wiped by a clean-up, so keep tools out of temp folders.
- Node.js 24 for the frontend (`frontend/`: `npm run lint`, `npm run build`, `npx vitest run`, `npm run test:browser`).
- Files in the server repo folder that belong to the owner and must never be committed: `Logo .jpeg` (modified), `AGENTS.md`, `.backend-diagnostic-*`, `db-audit-pytest-*`, `frontend/src/components/auth/`.

### 3.3 Key documents in the server repo

- `docs/SERVER_AUDIT_2026-11-28.md`: the full audit and roadmap (findings F1 to F20, phases M, L, X, E) with deploy and rollback notes.
- `docs/DEPLOYMENT_12GB_HDD.md`: sizing for the VM.
- `scripts/e2e_smoke.py`: end-to-end check with simulated agents (writes test data; never against a server with real data).
- `.github/workflows/ci-cd.yml`: CI (described in section 8).

### 3.4 Claude sessions that worked on this (desktop app)

| Session | Role | State on 5 Dec |
|---|---|---|
| Main development session (this one) | Server code, testing, reviews, coordination | Wrote this handover |
| "InsiEDR Git and server deployment" (`deploy-ops`, id `local_07d6d689-ccac-4dac-a6ec-37b3e519633e`) | Commits and pushes named files, runs commands on the VM. Insists on the owner's confirmation in its own chat before any VM change or agent-repo commit | Idle |
| "InsiEDR agent: Batch 0 read-only audit" (id `local_81739a96-b505-4b49-b4a1-cba3fd7c43dd`) | Agent repo: audits, fixes, CI tests | Idle |
| "InsiEDR: working agent-to-server log flow" (`e2e-log-flow`, id `local_cc27bcf2-a3e9-465b-ae4e-d91cbf3ddf95`) | Getting a real agent's logs into the dashboard; owns the server repo while the main session steps back | Waiting for the owner to install the agent on a lab PC |
| Earlier phase sessions (F1, F5/F9, F6, L1 to L4, X1, M1, E1/E2) | Finished work, merged into main | Archived or idle |

## 4. Current state (5 December 2026)

### 4.1 One-paragraph summary

The server works and is deployed on the VM: it runs server commit `d72d183`, all containers are healthy, sign-in works, and it has a new enrollment token. GitHub CI proves the full chain (simulated agents, encryption, PostgreSQL, ClickHouse, Redis, exports) on every push. The agent builds in CI, its installer and service tests pass on a Windows runner (agent commit `0d9c63b`), and an install package exists. What is missing is the real thing: no real PC has run the agent against the VM yet. The database on the VM is empty (0 agents, 0 logs). The current blocker is simply that the agent has not been installed on the lab PC yet. The leaked AES key and database passwords have not been replaced (an attempt failed and was rolled back), so the system must only see test data for now.

### 4.2 Status board

| Area | Status | Evidence |
|---|---|---|
| Server code | Working | Server CI on `d72d183`: backend, end-to-end, Kafka, frontend all pass |
| Server on VM | Deployed, healthy, empty | Ready 200, sign-in 200, `opentelemetry-api` 1.45.3, FastAPI 0.165.1, image from `d72d183` |
| Enrollment on VM | Ready (token added 5 Dec) | Backend sees a 64-character `INSIEDR_ENROLLMENT_TOKEN` |
| Agent build | Working | Agent CI `windows` job passes on `0d9c63b` (run 47480398678) |
| Agent installer | Working in CI | Service test: install, DPAPI sealing, pipe and folder permissions, crash recovery, resource use, uninstall |
| Real agent to real server | Not done | Agent not installed on any lab PC yet |
| Load and stress tests | Not done | Agent session's load test is on hold until the server is verified with a real agent |
| Secrets | Leaked, not replaced | Rotation attempt rolled back (section 7.4) |
| HTTPS | Not done | Server is plain HTTP |
| Repos | Public on GitHub | Only the owner can make them private |

### 4.3 VM configuration (by name, no values)

- `INSIEDR_ENVIRONMENT=development` (short admin keys accepted only in development).
- `INSIEDR_STORE_PLAINTEXT_PAYLOADS=true` (temporary, for testing; must become `false` for production).
- `INSIEDR_ENABLE_DETECTION_PIPELINE=false` (the owner controls detection).
- `INSIEDR_TELEMETRY_READ_BACKEND=auto`, `INSIEDR_REPLAY_WINDOW_HOURS=720`.
- `INSIEDR_AGENT_TOKENS` set (static tokens, about 498 characters), `INSIEDR_ENROLLMENT_TOKEN` set (since 5 Dec).
- Not set: `INSIEDR_SECRET_KEY`, `INSIEDR_PREVIOUS_AES_KEYS`, `DASHBOARD_ALLOW_CIDRS`.
- Dashboard admin key: `INSIEDR_OPERATOR_API_KEY` (a short development key chosen by the owner; username `admin`).

## 5. Server work done (chronological)

### 5.1 Audit and roadmap (28 November)

A full audit of log reception, scoring, dashboard and storage produced `docs/SERVER_AUDIT_2026-11-28.md`: 20 findings (F1 to F20) with plans and confidence scores, and enhancement phases E (operations), L (fast live telemetry), M (model integration layer) and X (smooth export). Overall end-to-end confidence was estimated at about 30/100 before and 85/100 after the planned fixes.

### 5.2 Findings fixed (28 November)

| Finding | What was wrong | Fix | Commit |
|---|---|---|---|
| F1, F16 | Batch and WebSocket ingest never ran risk scoring; live risk updates missing | Queued `risk_eval` job per stored batch, live risk push | `f9d5e90` |
| F5 | Enrollment token could take over an existing agent identity | Existing endpoint gets 409 unless it presents its own token; revoked gets 403; every attempt audited | `d0abcf6` |
| F9 | Batch route skipped replay and freshness checks | Event-time screening and encryption requirement | `d0abcf6` |
| F19 | WebSocket heartbeat lost tenant scope | Shared helper scopes it | `d0abcf6` |
| F20 | Schema changes (DDL) in the request path | Migrations only | `d0abcf6` |
| F6, F7 | Owner first wanted one dashboard without login; forwarded IP headers trusted from anyone | One shared principal, nginx IP allow-list option, real client IP only from trusted proxies | `9cdc46f`, `5686813`, `fcc396c` |
| F12, F13 | Risk events written in the wrong order; one bad outbox row blocked replication | PostgreSQL-first, bisect failing outbox batches, quarantine table | `d3136f3` |
| F17 | Compose drift | Healthchecks, limits, log rotation | `16654ce` |
| F4 | Detection pipeline off by default | Deferred by the owner (he controls it) | none |
| F3 | Model V3 not connected | Replaced by Phase M (integration layer only) | `17c6026` |

### 5.3 Phases delivered

- Phase M (model integration layer, no model work): package contract and manifest schema (`a2680be`), model registry and `/api/v1/models` (`98344af`), stub model and contract tests (`8ba6107`). The model itself was never touched, by the owner's instruction.
- Phase L (fast live telemetry): join-free PostgreSQL live path and `/events/tail` (`7ed56d6`), live tail prepend in the dashboard (`f3cde61`), single-flight caches and in-memory watermarks (`aaa25ad`), throttled live aggregates (`aa51f87`), PostgreSQL/ClickHouse read routing (`e0ff7c9`), time-ordered ClickHouse projection and hourly rollup (`16ea3e2`), unified retention policy and partition-only retention (`a8e4aad`).
- Phase X (smooth export): bounded-memory streaming export, XLSX cap, one export job at a time (`3504bd3`), export menu with progress and history (`7f87ede`).
- Phase E (operations): autoheal, healthchecks, backups, Prometheus/Grafana overlay (`16654ce`, `43129d6`), retention policy shown on the Storage Health page (`bc715ab`).
- Kafka ingestion and protobuf transport integrated (`f8c1983`). Kafka is optional and not used on the VM.

### 5.4 Dashboard and login (29 November to 3 December)

- White/dark-violet redesign and 429 retry resilience (`35eec5c`).
- The owner reversed the "no login" decision: login with roles restored and enforced by the API (`cf0ec65`, `068388a`), with real accounts stored as scrypt hashes (migration 026) and readable ML exports (`2a42034`). Roles: `soc_viewer`, `soc_analyst`, `senior_analyst`, `auditor`, `admin`. Central route permission table in `server/api/deps.py` (`ROUTE_PERMISSIONS`); unlisted write routes need admin.
- SOC Overview page removed; built dashboard files no longer tracked (`816c496`).
- Short dashboard keys accepted in development only (`d0571f3`).
- Complete dark theme (`b8a0a86`).

### 5.5 Fixes from testing and review (3 to 5 December)

| Commit | What was fixed |
|---|---|
| `6e6d5aa` | Saved views failed on PostgreSQL (boolean = integer, 503 on every request); login lockout now per address and username plus a per-address cap; Debian apt over HTTPS in Dockerfiles; `scripts/e2e_smoke.py` added |
| `bc3f886` | CI end-to-end job (real Compose stack with throwaway secrets); browser tests updated for the login and current dashboard; missing `Any` imports (lint) |
| `0c1c969` | Exports had empty log contents when plaintext storage is off: they now decrypt the stored envelope (only while PostgreSQL still holds it) |
| `f4a1a7c` | Tests listed routes the old FastAPI way; a permission test was passing on an empty list |
| `86bcb5a` | npm audit: 11 vulnerabilities (1 critical, 1 high) fixed, 0 left |
| `4422005` | Bug 1: a batch the server cannot decrypt now gets 503 + Retry-After 60 s instead of 422, so the agent keeps it. Bug 2: events up to 48 h ahead (fast PC clock) are stored and flagged instead of refused. Health alerts `undecryptable_batches`, `agent_clock_ahead` |
| `fd95d10` | Bug 7: encrypted payloads filed by arrival time, so retention no longer deletes late logs immediately |
| `57c2a55` | Bugs 3 and 4: ML training export now has features for critical and failed events, and no repeated or missing rows while logs arrive |
| `324ed8f`, `c147454`, `4c15bb6` | CI secret and image scanners actually run (pinned images), findings shown as annotations, pip and setuptools upgraded, Alpine and Debian security updates, `.gitleaksignore` for reviewed false positives, CI fails only on fixable CVEs |
| `eb71901` | Pinned `opentelemetry-api` below 1.46: version 1.46.0 (released 4 Dec) breaks every FastAPI request |
| `d72d183` | Default replay window raised from 24 h to 720 h (30 days); events older than the window are counted and raise health alert `late_events_dropped` |

## 6. Agent work done

The agent work was done mostly by the agent session. Summary from the agent repo history (newest last):

- 26 to 28 November: removed an exposed key from code, hardened the service lifecycle, strict window boundaries, atomic updater, protobuf telemetry, secure transport, spool updates, 3-minute window latching (`a832a65`, `bae9540`, `bdadab7`, `bfe00f2`).
- 2 December, enterprise batches: installable package (Batch 0.5, `45f1fd0`), collector supervision and bounded shutdown (Batch 1, `f4016ee`), clean SCM service management (Batch 2, `f56aee7`), health states and heartbeats on their own timer (Batch 4, `6035de9`), damaged-spool recovery and cleanup (Batch 5, `c2c4061`), legacy Python agent retired (`e472373`), vulnerable libraries updated (`000150f`).
- 3 December: collectors send individual events with real times (`eb214e8`), correct ETW provider IDs (`861b10d`), fixes for print, WMI, memory, browser and file-share telemetry (`435aaed`), network, enrollment, policy, update, performance and deployment batches (`989bf40`), rusqlite and x25519 upgrades for advisories, DPAPI encryption of key and tokens on disk (`8734197`), local pipe impersonation blocked (`876527b`), alerts and task results kept through crashes (`255c3b0`), AMSI, clipboard and USN fixes.
- 4 December: USN journal control code fix (`e733cd7`).
- 5 December: CI service test of the installed agent (`d382760`), installer quoting and folder fixes (`72d6485`, `59f7ab1`, `f87c336`, `dec010a`), token-only install with `site.key` and default server URL, duplicate docs and scripts removed (`f38b837`), service built as a console program so `--seal-config` and `--version` work from the command line (`2780ccd`), mock-server sender tests including re-enrollment and a 5,000-event burst (`c4e492b`), uninstall deletes in-use files at restart (`0d9c63b`).
- Live collector checks run in CI on a real Windows runner (10 checks passing on `861b10d`, more added later). USB, keystrokes and user activity cannot be tested in CI and need a real PC.

### 6.1 Agent package (deploy/InsiEDR-Package)

Files: `install.bat`, `uninstall.bat`, `status.bat`, `detect.ps1`, `agent_config.json`, `INSTRUCTIONS.txt`. The default server URL in `agent_config.json` is `http://172.16.22.198`. Installed configuration: `C:\ProgramData\InsiEDR\agent_config.json` (administrators only); log: `C:\ProgramData\InsiEDR\logs\insiedr-service.log`. Service name `InsiEDR`.

## 7. What failed, and why

### 7.1 The VM hung (3 December)

SSH accepted the key then hung; later SSH gave no banner and the website accepted connections but never answered, while ping worked. The console also froze. Diagnosis from outside: closed ports were refused quickly, so the network path worked and the VM's programs were stuck. The likely cause was an unrestricted Docker image build that I had started on the slow HDD with no resource limits. Recovery needed the VM admin; it came back on 4 December (up 12 hours, load 0.17). Lesson: run heavy work with `nice -n 19 ionice -c3`, watch load, stop above 20.

### 7.2 The VM kept showing the old dashboard (2 to 3 December)

Full image builds failed on the VM because plain HTTP to the Debian mirror is blocked there, so the backend image was never rebuilt; layered images built on the running image were used as a workaround. Fixed by switching apt to HTTPS in the Dockerfiles (`6e6d5aa`). The 5 December deploy built `d72d183` successfully on the VM.

### 7.3 opentelemetry-api 1.46.0 broke every request (4 December)

CI and Docker install the newest dependency versions. `opentelemetry-api` 1.46.0 changed `get_logger`, which FastAPI calls, so every request failed with a TypeError. Backend, end-to-end and Kafka CI went red on a commit that changed only CI files. Reproduced locally, fixed by a pin (`eb71901`). Lesson: dependencies are unpinned. `constraints.txt` exists but is stale (FastAPI 0.142.2) and unused. Decide whether to use it (section 10).

### 7.4 Secret rotation (Phase 1) failed and was rolled back (5 December)

Goal: new AES key, new PostgreSQL, Redis and ClickHouse passwords, new enrollment token, session secret and admin key, then deploy.

- First attempt stopped because ClickHouse's `default` user cannot be changed with SQL (`ACCESS_STORAGE_READONLY`): in this setup the password comes from `CLICKHOUSE_PASSWORD` in `.env` and is applied when the container is created. The PostgreSQL change was undone.
- Second attempt: PostgreSQL accepted the new password (changed inside the database first), but after the restart the backend still failed with `password authentication failed for user "insiedr"`, because the containers were still using a different value. The cause was not found. Suspicion: Docker Compose took the variable from somewhere other than `.env` (an exported shell variable in the deploy shell, or a cached value), or `.env` was edited in a way Compose did not read. Everything was rolled back to the old secrets; the server is healthy.
- Afterwards the deploy session confirmed that the containers now match `.env` for every secret it checked.
- Unapplied new values remain in `~/insiedr-backups/env-phase1-new-20261205T035516Z`. The two unused files in `~/insiedr-secrets/` were deleted.

### 7.5 First pilot attempt: no logs (5 December)

The server logged no request from any agent in 20 minutes. Reason: the agent was not installed on the lab PC yet. On this development PC the downloaded unsigned package was removed by Windows Security or Application Control, so the owner chose to run the pilot on a lab PC.

### 7.6 Smaller failures worth knowing

- My background CI checks failed twice because the Python environment in the temp folder was deleted; rebuilt in the user folder.
- `tests/test_performance_benchmark.py` fails on this laptop (median about 105 to 110 ms against a 100 ms limit). It passes in CI. Not loosened.
- The end-to-end test script first re-encrypted batches on resend (the real agent resends identical bytes), which made the server's correct 409 look like a failure. The script was fixed.
- A Phase 1 message I forwarded was not enough for the deploy session; it requires the owner's confirmation in its own chat. Plan for that.

## 8. CI status

### 8.1 Server CI (`.github/workflows/ci-cd.yml`)

Jobs: `secrets` (gitleaks), `backend` (ruff, mypy, pytest with real PostgreSQL, pip-audit), `kafka-ingestion`, `frontend` (type check, lint, build, browser tests, npm audit), `manifests` (Kubernetes render), `images` (build backend and frontend images, Trivy scan), `end-to-end` (real Compose stack, `scripts/e2e_smoke.py`), then publish and promotion jobs that only run when everything passes.

State on `d72d183`: backend, end-to-end, Kafka, frontend, frontend image and manifests pass. Still red:

- `secrets`: history scan shows only the 4 real AES key leaks (`.env`, `.env.example`, `scripts/run_soc_batch_matrix.py`, `scripts/run_real_sensor_matrix.py`); the current-files scan shows 13 findings in committed datasets under `exports/` (mostly `file-integrity-monitor` CSVs, including `SIM_*` folders), not yet reviewed.
- `images (backend)`: one fixable finding left, an old `setuptools` 70.3.0 copy somewhere in the image (the scan does not say where, even after `setuptools` 84 was installed). Debian findings without a fix (SQLite, OpenSSL, ncurses, curl, libsystemd0) are warnings only.

CI results are public: `https://api.github.com/repos/soms36-DefSec/InsiEDR_Server/actions/runs`. Annotations show at most 10 errors per step.

### 8.2 Agent CI

The `windows` job (build, clippy, tests, live collector checks, packaging, installed-service test) passes on `0d9c63b`. The `secrets` job fails on every run because `GITLEAKS_IMAGE` is not set in that repo and the leaked key is in its history. The `unsigned-windows-agent` artifact is the install package.

## 9. Security status

- The shared AES key leaked in the public history of both repos (server: `.env` committed on 21 September, `.env.example`, two scripts; agent repo history). The committed server `.env` also held the PostgreSQL, Redis and ClickHouse passwords. The live server still uses these old values.
- Both repositories are public. Only the owner can make them private (Settings, General, Danger Zone). After that, CI results need sign-in to read.
- The server is plain HTTP. Agent tokens, the enrollment token and dashboard sessions cross the campus network unencrypted.
- Plaintext payload storage is on (testing).
- The admin key is short (development only).
- `DASHBOARD_ALLOW_CIDRS` is not set (dashboard reachable from any address).
- A passphrase-less SSH key on this PC is in the VM's `authorized_keys`; remove it when access is no longer needed.
- Rule until fixed: test data only, no real student data.

## 10. What still needs to be done (prioritised)

### 10.1 Now: get real logs flowing (the owner's top priority)

1. Install the agent on one lab PC (section 11) and confirm: service running, enrollment succeeded, batches answered 202, events in the Log Explorer, readable rows in the ML training export.
2. If nothing arrives, check in this order: the connectivity test from the PC, `status.bat`, the agent log, the nginx access log and backend log on the VM (`docker compose logs --tail 200 backend nginx`), and the `agents` and `agent_credentials` tables.
3. Restart the PC and confirm the agent comes back and resends anything it held.
4. Write the runbook `docs/AGENT_PILOT_RUNBOOK.md` in the server repo (no secret values) so the owner can install on more lab PCs.

### 10.2 Next: make it safe for real data

1. Make both GitHub repos private (owner).
2. Replace the leaked secrets, with no agents depending on them yet if possible. First find why the containers kept the old PostgreSQL password (section 7.4): check `docker compose config` output for the substituted value (compare hashes only), check the deploy shell for exported variables, and recreate containers with `docker compose up -d --force-recreate`. ClickHouse: just change `CLICKHOUSE_PASSWORD` in `.env` and recreate the container. If agents are already enrolled when the AES key changes, set `INSIEDR_PREVIOUS_AES_KEYS` (`default:<old hex>@<expiry>`) and give the agents the new key (the agent's `site.key` holds the base64 form).
3. HTTPS: certificates on nginx, agents configured with `https://` and `--tls-ca` for a private CA.
4. `DASHBOARD_ALLOW_CIDRS` for campus or admin addresses only.
5. A strong admin key and `INSIEDR_SECRET_KEY`; `INSIEDR_ENVIRONMENT=production` (production refuses short keys and plaintext storage).
6. `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`, then decide what to do with plaintext already stored.

### 10.3 Then: prove it scales

1. Load test on the VM with simulated agents (`scripts/loadtest_500_endpoints.py`, `scripts/simulate_agents.py`), at low priority, ramping 50, 100, 250, 500 PCs, with a stop condition on load. The agent session has a plan ready (simulated agents named `LOADTEST-*`, cleaned up afterwards).
2. Stress and failure tests: database restart, ClickHouse down, full disk, network loss, server overload. Confirm no log is lost (agents keep and resend).
3. Measure ingest latency, dashboard query times and export speed on the HDD; tune.

### 10.4 Open bugs and decisions

- Bug 5 (decision needed): with plaintext storage off, ClickHouse never receives the encrypted contents, so readable log contents disappear when PostgreSQL deletes the encrypted copy (14 days by default, 7 in `.env.example`). Decide how many days of readable logs the ML team needs (suggested 30), estimate disk use from real log sizes, then extend PostgreSQL retention or send encrypted envelopes to ClickHouse.
- Bug 8: no admin function to reset or revoke an agent's token. A reinstalled PC gets 409 forever; a token revoked by hand in the database keeps working until the backend restarts (in-memory credential cache).
- Bug 9: a database error during agent authentication returns 401 instead of 503, so agents try to re-enroll needlessly.
- Bug 10: saving over someone else's saved view reports success but saves nothing.
- An agent whose batch has every event outside the replay window gets 422 and quarantines it (events older than 30 days; would be deleted by retention anyway).
- If an agent has the wrong key, the 503 holds that PC's later batches behind the first one. A future agent change could let newer batches pass.
- The old `setuptools` copy in the backend image.
- The 13 `exports/` dataset findings: review, and decide whether those datasets belong in a public repo.
- Dependencies are unpinned (section 7.3). Option: use `constraints.txt` in CI and Docker and update it deliberately.
- The local timing benchmark threshold (keep or loosen; ask the owner).
- Old test stack `~/insiedr-e2e` can be removed (containers and its own volumes only, project `insiedr_e2e`, with the owner's OK).

### 10.5 Agreed for later (contracts already agreed with the agent session)

- Per-agent AES keys, after HTTPS: `AgentRegisterResponse` adds `aes_key_base64` (32 random bytes) and `key_id` when a token is issued; the server picks the key by envelope `key_id` and falls back to the shared key during migration. The agent side already accepts rotated credentials.
- Agent self-update, after the pilot: `GET /api/v1/agent/update/manifest?channel=stable&current=<version>` (204 or the signed manifest) and `GET /api/v1/agent/update/download/{version}`, both with the agent token. Files are signed offline with an ed25519 key; the server never signs.
- Code signing for the agent executables, so antivirus and Application Control stop removing them.

## 11. Pilot install on a lab PC (step by step)

1. On the lab PC, open the agent repo's latest successful CI run (Actions tab of `soms36-DefSec/InsiEDR_agent`, run built from `0d9c63b` or newer, `windows` job green) and download the `unsigned-windows-agent` artifact. Windows may warn that it is unsigned.
2. Unzip it to a folder, for example `C:\InsiEDR-Package`.
3. Create `site.key` in that folder: one line holding the server's AES key in base64. The server keeps it as 64 hex characters in `INSIEDR_AES_KEY` in the VM's `.env`. Convert it without showing it on screen, for example in PowerShell on the lab PC after copying the hex value into a variable: `$hex = '<64 hex characters>'; [Convert]::ToBase64String([byte[]] -split ($hex -replace '..', '0x$& ')) | Set-Content -NoNewline C:\InsiEDR-Package\site.key`. Never paste the key into chat, email or Git.
4. Copy the enrollment token from `~/insiedr-secrets/enrollment_token` on the VM.
5. Open an elevated command prompt (Run as administrator) in the package folder and run: `install.bat --enrollment-token "<TOKEN>"` (the server URL defaults to `http://172.16.22.198`).
6. Check: `status.bat`, then `Get-Service InsiEDR` in PowerShell (Running).
7. Connectivity test: `Invoke-WebRequest -UseBasicParsing http://172.16.22.198/api/health/live | Select-Object StatusCode` (expect 200).
8. Within about 3 minutes, sign in to the dashboard (`http://172.16.22.198`, username `admin`), open Log Explorer and look for the PC's hostname. On the VM, the `agents` table should have one row.
9. Agent log on the PC: `C:\ProgramData\InsiEDR\logs\insiedr-service.log`.
10. Uninstall if needed: `uninstall.bat` (options `--silent`, `--keep-data`).

## 12. Operations reference

### 12.1 Useful VM commands (run as `sastra` in `~/InsiEDR_Server`)

- Status: `uptime; free -h; df -h /; docker ps --format '{{.Names}} {{.Status}}'`
- Health: `curl -s -m 10 http://localhost/api/health/ready`
- Logs: `docker compose logs --tail 200 backend nginx`
- Database counts: `docker compose exec -T db psql -U insiedr -d insiedr_db -c "select count(*) from agents; select count(*) from raw_payloads;"`
- Deploy a new commit: `git pull --ff-only`, then `nice -n 19 ionice -c3 docker compose build backend`, then `docker compose up -d`. Back up first: `docker compose exec -T db pg_dump -U insiedr -Fc insiedr_db > ~/insiedr-backups/<name>.dump` and check it with `pg_restore -l`.
- Never `docker compose down -v` on `insiedr_server` (deletes all data).
- With `ssh host 'bash -s'`, add `</dev/null` to docker commands or they swallow the rest of the script.

### 12.2 Testing reference

- Backend: `C:\Users\somes.KAUSHIK\.venvs\insiedr-server\Scripts\python.exe -m pytest -q -p no:cacheprovider -W ignore tests --ignore=tests/test_hpke.py --ignore=tests/test_hpke_stress_benchmark.py` from the server repo (684 pass on 5 Dec; only the benchmark fails on this laptop).
- Frontend (in `frontend/`): `npm run lint`, `npm run build`, `npx vitest run` (38 tests), `npm run test:browser` (4 tests).
- End-to-end: CI job `end-to-end`, or `python scripts/e2e_smoke.py --base <url> --i-know-this-writes-test-data` inside the backend image against a throwaway stack (needs `INSIEDR_AES_KEY`, `INSIEDR_ENROLLMENT_TOKEN`, `INSIEDR_OPERATOR_API_KEY`).
- Key test files added in this period: `tests/test_ingest_no_log_loss.py`, `tests/test_ml_export_bugs.py`, `tests/route_helpers.py`, additions in `tests/test_smooth_export_x1.py`.

## 13. Owner decisions (do not reverse without asking)

- `main` branch only, in both repos; no feature branches.
- Do not work on the ML model itself (`model/` code, training, artifacts). Detection pipeline (F4) is the owner's switch and stays off.
- The large microservices architecture plan was cancelled (5 Dec). Kubernetes only when a second machine exists.
- No Elasticsearch, Spark, Flink or vector database.
- Login with roles is kept (reversed the earlier no-login decision).
- Critical alerts may wait about 3 minutes (the agent's 180 s window).
- Plaintext payload storage on only for testing; off for production.
- Short admin key only in development (owner chose it).
- The owner declined changing the `sastra` password.
- Pilot runs on a lab PC, not this development PC.
- Priority now: a working agent-to-server flow over further code analysis.

## 14. Rules every agent followed

- Never print secrets; check by name and length. Never put secrets in chat, Git or messages to other sessions.
- Ask the owner before every push to `main`, every deploy or restart on the VM, every agent-repo commit, anything destructive, and anything with real student data. The deploy session requires the confirmation in its own chat.
- Stage files by explicit path; never `git add -A`. Never commit the owner's own files (section 3.2). Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Test locally before every push, then read CI; a push counts as done only when CI's backend and end-to-end jobs pass.
- Heavy work on the VM at low priority with a stop condition; never `down -v` on the live project; never run the end-to-end script against a server with real data.
- One writer per repo at a time; coordinate through the sessions listed in section 3.4.

## 15. Commit index (server, newest first since 20 November)

d72d183, eb71901, 4c15bb6, c147454, 324ed8f, 57c2a55, fd95d10, 4422005, 86bcb5a, f4a1a7c, 0c1c969, bc3f886, 6e6d5aa, b8a0a86, d0571f3, 816c496, 2a42034, afa9044, cf0ec65, 068388a, 35eec5c, 8e10d42, 7f87ede, 3504bd3, 73fc201, 43129d6, 16654ce, d0abcf6, fcc396c, 5686813, 9cdc46f, bc715ab, a8e4aad, d3136f3, c1b7788, e0ff7c9, 16ea3e2, aa51f87, aaa25ad, bed5f42, f3cde61, 7ed56d6, 8ba6107, 98344af, a2680be, f9d5e90, f8c1983, b3f2ae0, 6ccd3e0, e0f62b0, e23e880, 3784828.

Agent, newest first since 20 November: 0d9c63b, c4e492b, 2780ccd, f38b837, 992367f, 5f51bcc, 548bb93, dec010a, 59f7ab1, f87c336, 72d6485, d382760, e733cd7, 8ee2d65, f0b1727, 3e741f4, 231cb44, 1c3d105, 255c3b0, 876527b, 8734197, 5220aef, cee5a51, 989bf40, 435aaed, 861b10d, a7aa2a5, eb214e8, 000150f, c2c4061, 6035de9, f56aee7, e472373, a1d8c7a, f4016ee, 45f1fd0, bdadab7, bfe00f2, bae9540, 513b8b4, 6373273, a832a65.
