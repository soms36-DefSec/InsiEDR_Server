# InsiEDR delivery and Kubernetes operations

## Runtime architecture

```mermaid
flowchart TD
    SOC["SOC browser"] -->|"TLS, WebSocket, SSE"| Edge["F5 NGINX Ingress"]
    Fleet["Windows fleet"] -->|"mTLS and agent token"| Edge
    Edge -->|"/"| Web["Static React frontend"]
    Edge -->|"/api"| API["FastAPI replicas"]
    API -->|"Durable acceptance and outbox"| PG[("PostgreSQL")]
    API -->|"Pub/Sub and task queue"| Redis[("Redis")]
    PG -->|"Fenced outbox claims"| Copy["Replicator in API process"]
    Copy -->|Analytics batches| CH[("ClickHouse")]
    API -->|"In-flight requests per pod"| Monitor["Prometheus and Adapter"]
    Monitor --> HPA["Backend HPA"]
    HPA --> API
```

| Component | Deployment decision | Readiness and failure boundary |
|---|---|---|
| Frontend | Non-root static NGINX, independently deployable | Same-origin API, SSE, and WebSocket requests go to the backend through Ingress. Roll both images as one GitOps revision. |
| FastAPI | One Uvicorn process per pod, HPA and PDB | Startup waits for initialization. Readiness checks durable storage. PostgreSQL is the write authority. |
| PostgreSQL 16 | Managed high availability in staging and production, or CloudNativePG | Dev StatefulSet provides a stable DNS name and RWO volume. Standalone resources do not provide replication, promotion, or PITR. |
| ClickHouse | Managed analytics in staging and production, or the Altinity operator on a dedicated data pool | Dev StatefulSet is a single replica using the Compose-era image. Production replication requires Keeper and explicit replicated table engines and routing. |
| Redis | In-cluster AOF-backed StatefulSet for dev. Use managed HA Redis or a tested operator for staging and production. | Pub/Sub notifications can be lost. REST can repair dashboard state. Redis also backs queued work, so durable queue recovery and the failover loss budget need separate tests. |
| Endpoint software | Native Windows deployment | Rust binaries and the Python executable remain on Windows hosts. Production mTLS activation requires fleet transports that present client certificates. |

The current application still starts task consumers, an outbox reconciler, and an operations monitor inside each FastAPI process. PostgreSQL migrations use an advisory lock and the outbox uses fenced claims. Verify restart and concurrent claim behavior before raising the replica ceiling. Scheduled maintenance, local RAM telemetry, and the pod-local ClickHouse DLQ are disabled in the Kubernetes application overlays. PostgreSQL plus retained outbox records remain the recovery sources. Export unreplayable or historical ClickHouse data before migration. Do not enable the encrypted v3 RAM journal on a Deployment with disposable storage. Reserve capacity for detection and model loading separately from API CPU, measure both ingest and inference under load, and split worker roles before adding heavier models. Keep warm replicas and select a memory-optimized pool if measured memory residency requires it.

## Render and provision

From the server repository root:

```bash
kubectl kustomize deploy/kubernetes/overlays/dev
kubectl kustomize deploy/kubernetes/overlays/staging
kubectl kustomize deploy/kubernetes/overlays/production
kubectl apply --dry-run=server -k deploy/kubernetes/overlays/production
```

The last command requires a configured cluster and platform CRDs. Set the overlay DNS names, TLS certificate subjects, backend Origin allowlist, and agent routing hostname together. Install the maintained F5 NGINX Ingress Controller and CRDs in `nginx-ingress` with IngressClass `nginx`. Use the chart's service configuration for a TCP load balancer so the controller receives the original TLS connection. The retired community ingress-nginx controller uses different annotations and does not implement the F5 `Policy` kind. Configure upstream load balancer idle timeout above 120 seconds. Keep the backend Service private and use a CNI that enforces the supplied ingress policies. Apply environment-specific egress allowlists for DNS, managed data services, telemetry destinations, and dependency endpoints.

```bash
helm upgrade --install insiedr-edge oci://ghcr.io/nginx/charts/nginx-ingress \
  --version 2.9.0 --namespace nginx-ingress --create-namespace \
  --values deploy/kubernetes/platform/nginx-values.yaml
```

In dev, build `insiedr-backend:dev` and `insiedr-frontend:dev` with the corresponding Dockerfiles and load them in the cluster. The dev stateful resources use the default StorageClass with retained claims. Select a zonal, encrypted SSD CSI class with `WaitForFirstConsumer`, expansion support, snapshot/restore capability, and a `Retain` reclaim policy when provisioning persistent databases. Size ClickHouse by retention, cardinality, and merge headroom. For self-managed production, use a ClickHouse operator for schema and topology operations and a dedicated tainted SSD pool for data nodes. The two choices serve different purposes. Run Keeper with an independently spread three-node quorum, isolate keeper and query/merge capacity, and monitor replica lag, parts, disk pressure, and query limits. Apply replicated DDL and validate table engines before configuring multiple ClickHouse replicas. Use object-store backups and rehearsed ClickHouse restore plus PostgreSQL WAL/PITR. Pin every production platform image to an approved digest.

### Secret interfaces

Provision these Secrets separately with a cloud secret manager and an operator or an equivalent approved process. Apply namespaces before provisioning. Passwords, private keys, and tokens belong outside Git. Verify namespace-scoped RBAC and encryption at rest. Use separate principals in each environment.

| Name | Required keys or fields |
|---|---|
| `insiedr-runtime` | `INSIEDR_DATABASE_DSN`, `INSIEDR_REDIS_URL`, `INSIEDR_SECRET_KEY`, `INSIEDR_OPERATOR_ROLES` or `INSIEDR_OPERATOR_API_KEY`, and `INSIEDR_AGENT_TOKENS` or `INSIEDR_AGENT_BEARER_TOKEN`. For managed ClickHouse also set `INSIEDR_CLICKHOUSE_HOST`, `INSIEDR_CLICKHOUSE_PORT`, `INSIEDR_CLICKHOUSE_DB`, `INSIEDR_CLICKHOUSE_USER`, `INSIEDR_CLICKHOUSE_PASSWORD`, and `INSIEDR_CLICKHOUSE_SECURE=true`. |
| `insiedr-aes` | `key` containing the configured AES-256 key in an application-supported file format. |
| `insiedr-hpke` | One `<key-id>.pem` or `<key-id>.key` per X25519 private key. The file stem identifies the key. |
| `insiedr-soc-tls`, `insiedr-agent-tls` | `kubernetes.io/tls` Secrets containing the correct server certificate and private key. |
| `insiedr-agent-client-ca` | `ca.crt` with issuing CA chain, and optionally `ca.crl` with the CRL if applicable. |
| `insiedr-postgres`, `insiedr-clickhouse`, `insiedr-redis` | Dev-only `password` keys. Redis also requires a `redis.conf` key with authentication enabled and the same password for the local probe. Use authenticated URLs in the backend runtime Secret. |

Use a verified PostgreSQL TLS DSN and a `rediss://` URL backed by the intended trust roots for managed services. Add a read-only trust bundle mount if the provider CA is private. For private GHCR images, use an approved pull identity and add its scoped imagePullSecret to the Deployment pod specs. Publish operator keys and shared signing inputs consistently across API pods. Rotate HPKE by mounting the new and old keys on every replica, rolling all pods, then provisioning fleet public keys and retiring the old key after the replay window. AES-GCM uses a shared key in the current mode. Coordinate client and server rotation. Changes to mounted files and environment-backed secrets require a controlled restart because the crypto plugins initialize in the process lifespan.

### Autoscaling and mTLS

Install Metrics Server and merge the [Prometheus Adapter rule](monitoring/adapter-values.yaml) with the cluster adapter configuration. Apply [the PodMonitor](monitoring/pod-monitor.yaml) and make sure the cluster Prometheus instance selects it. The HPA uses 65% CPU utilization and, in production, targets an average of eight executing ingest POSTs per pod. Verify that the custom metrics API exposes the metric for all production backend pods, including pods that report zero. Missing metric data may inhibit scale-down. Treat eight as an initial staging value. Load test it with real encrypted payload sizes and watch the oldest workload age, p99 acknowledgement delay, RSS, outbox backlog, and Redis capacity. At the production maximum, plan for up to nine API pods during a rolling surge and 72 PostgreSQL connections at eight per pod, plus other clients. Include temporarily terminating pods in the infrastructure budget. Restrict access to the internal metrics endpoint. Scale deployment roles independently when available.

The agent hostname requires a client certificate and separately verifies the bound agent credential. The production application restricts agent-authenticated requests to that hostname, while operator clients retain their browser session and the dashboard loads without a client certificate. Before onboarding the existing fleet, validate client certificate provisioning or a trusted mTLS egress proxy. Verify legitimate heartbeats, public key retrieval, durable ingest and acknowledgement, rejection without a certificate, and Host/SNI mismatch rejection. A token on the dashboard hostname must fail on agent-authenticated routes. During fleet migration, use staging or a separately controlled legacy endpoint and keep a single durable write authority. The existing agent release was not shown to send a client certificate.

## GitHub Actions, release, and rollback

| Trigger | Server | Windows agent |
|---|---|---|
| PR and manual run | Python 3.11, pytest with a PostgreSQL 16 service, Ruff, mypy on enrolled modules, TypeScript, production-source ESLint, Vite, Playwright, pip/npm audits, secrets, Kustomize, and two image scans | Windows collectors and Cargo tests, Clippy, pip and Cargo audits, PyInstaller build/CLI smoke test, secrets scan, native release build |
| Push to `main` | Publish the exact scanned archives as `sha-<full-commit>` and propose both immutable digests in a staging PR | Produce checksummed CI artifacts |
| Protected `vMAJOR.MINOR.PATCH` tag reachable from `main` | Publish the immutable version tag, propose the exact pair for staging, and require that pair on the merged staging overlay before opening a production PR. Attach image references and SBOMs to generated release notes. | Create generated release notes and an unsigned draft. Apply the organization's signing and Windows installation gates before shipping. |

Set repository variables `GITLEAKS_IMAGE` in both repos, `TRIVY_IMAGE` in the server, and `INSIEDR_AGENT_REF` to a compatible full agent SHA in the server. Use approved official scanner images by SHA-256 digest. The cross-repo checkout expects the agent commit to be readable on an unprivileged runner. For a private agent repository, configure an approved narrowly scoped checkout identity and split trusted cross-repository verification from untrusted PRs. The server repository currently tracks a dotenv file. Verify and remediate it with the configuration owner before enabling delivery. Revoke any exposed credentials and preserve the necessary local values in the intended secret store. Secret scans intentionally cover history and current files with redacted output. Treat a finding as a release blocker.

Create `staging` and `production` GitHub environments. Protect main and SemVer tags, require the CI jobs and reviewer approval on deploy PRs, and require production environment approval before the workflow can open a promotion PR. Configure `GITOPS_TOKEN` as a narrowly scoped bot credential able to push a promotion branch and open a PR if required by the repository. The fallback GitHub token requires the Actions setting permitting PR creation and may require manual approval or dispatch of PR checks. Use protected branch rules and require an exact digest diff review. Set up the [Argo CD resources](argocd/) after an initial promotion replaces the bootstrap image tags, and provision external state, TLS, Secrets, and registry pulls before allowing sync. Treat release notes as evidence of artifact publication. Track deployment success separately by Argo sync and health at the merged Git revision.

For production, merge the release's staging PR and verify Argo sync, health, and API/ingest smoke checks for the exact digest pair before approving the production job. The production job checks the staging Git revision. If another staging promotion replaces the pair before approval, restore the intended pair in a reviewed staging commit and verify it again. Once a promotion PR merges, Argo automatically reconciles the selected overlay. Roll back by reverting that Git merge or restoring the previous image pair in a reviewed Git commit, then verify sync and health. Database migrations must remain compatible with the previous application version during rollout. Once the database has accepted new writes, keep a single writer through rollback and use a rehearsed forward fix or restore/replay for incompatible migrations. Preserve old digests and evidence long enough to meet the rollback window.

### Platform references

- [F5 NGINX Ingress annotations](https://docs.nginx.com/nginx-ingress-controller/configuration/ingress-resources/advanced-configuration-with-annotations) and [client certificate policy](https://docs.nginx.com/nginx-ingress-controller/configuration/policy-resource/policy-reference/)
- [Kubernetes HPA](https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/) and [Prometheus Adapter configuration](https://github.com/kubernetes-sigs/prometheus-adapter/blob/master/docs/config.md)
- [Argo CD automated sync](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/) and [GHCR publishing](https://docs.github.com/en/packages/managing-github-packages-using-github-actions-workflows/publishing-and-installing-a-package-with-github-actions)
- [CloudNativePG recovery](https://cloudnative-pg.io/documentation/current/bootstrap/) and [Altinity ClickHouse replication](https://github.com/Altinity/clickhouse-operator/blob/master/docs/replication_setup.md)
