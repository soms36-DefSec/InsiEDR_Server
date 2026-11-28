# Kafka ingestion

The optional Compose overlay adds one persistent KRaft broker on the single Linux host. Agents continue sending authenticated HTTPS batches or WebSocket frames to their existing URLs. The legacy encrypted log routes use the same buffer. Enrollment, task delivery, queries and dashboard WebSockets keep their existing paths.

## Delivery contract

1. FastAPI authenticates the endpoint, validates the envelope and batch, and applies the route's existing admission limits. One Kafka record contains one validated batch. A hash of the tenant and endpoint IDs selects the partition.
2. The producer compresses and encrypts the internal record with AES-256-GCM. The topic and routing key are authenticated with the ciphertext. Agent tokens stay at the API. The producer uses idempotent sends and requires acknowledgments from all in-sync replicas.
3. Each backend process starts one consumer in the shared storage group. The consumer calls the existing durable storage adapter. In the PostgreSQL deployment, the payload and ClickHouse outbox entry commit together. With the RAM telemetry adapter, the existing durable journal and replay rules apply.
4. The consumer sends the outcome through a short-lived Redis reply keyed to the individual request. The API then returns the existing ACK and control directive. Consumers commit offsets after durable handling and reply publication. A replay after a crash goes through storage deduplication again.

The batch ACK confirms durable storage acceptance. ClickHouse visibility still follows asynchronous replication. A ten-second confirmation budget bounds the normal wait. Broker failure, a full producer queue, storage failure, or a missing receipt yields a retryable response. The endpoint retains its spool and retries with the original batch ID. Delivery is at least once. Identical retries can generate multiple Kafka records. Storage owns the duplicate and conflict decisions. Application-level validation failures can be returned to the requesting agent and consumed without blocking the partition.

## Enable on the Compose host

Use the server repository's existing `.env` and database, Redis and TLS settings. Set `INSIEDR_KAFKA_RECORD_KEY` to a persistent base64 encoding of 32 random bytes. Generate the value once with `openssl rand -base64 32` and keep it in the deployment secret store. All backend replicas need the same value while this topic contains records that may be replayed.

```sh
docker compose -f docker-compose.yml -f docker-compose.kafka.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.kafka.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.kafka.yml ps -a
docker compose -f docker-compose.yml -f docker-compose.kafka.yml exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --describe --topic insiedr.telemetry.v1
```

The initializer exits successfully once the topic exists. The broker and backend share a dedicated internal network. The broker has no published host port. The overlay adds a 1 CPU and 1 GiB limit to the base stack, bringing the steady-state container memory limits to 10 GiB before any SDS services. The topic has three partitions, one replica, 24-hour retention and a 1 GiB retention target per partition. Deletion happens by segment. Reserve extra space for active segments, delayed cleanup, Kafka metadata and the databases. A single broker shares the host's disk failure domain.

## External Kafka or Kubernetes

Set the following values on the backend deployment. The existing Kubernetes Deployment imports `insiedr-config` and `insiedr-runtime`. Put credentials and the record key in the runtime Secret. Use a dedicated topic and group for each environment. Create the topic before starting the backend. The Compose initializer configures the local topic only.

| Setting | Value or purpose |
|---|---|
| `INSIEDR_KAFKA_BOOTSTRAP_SERVERS` | Comma-separated reachable broker addresses. An empty value selects direct ingestion. |
| `INSIEDR_KAFKA_TOPIC`, `INSIEDR_KAFKA_GROUP` | Default to `insiedr.telemetry.v1` and `insiedr-storage-v1`. Keep the group ID stable across restarts. |
| `INSIEDR_KAFKA_RECORD_KEY` | Shared 32-byte secret, base64 encoded. Use a separate key from agent transport keys. |
| `INSIEDR_KAFKA_SECURITY_PROTOCOL` | Use `SSL` or `SASL_SSL` for external brokers. The isolated Compose listener uses `plaintext`. |
| `INSIEDR_KAFKA_SSL_CA_LOCATION`, `INSIEDR_KAFKA_SSL_CERTIFICATE_LOCATION`, `INSIEDR_KAFKA_SSL_KEY_LOCATION` | Mounted file paths for the broker CA and, for mutual TLS, the client certificate and private key. |
| `INSIEDR_KAFKA_SASL_MECHANISM`, `INSIEDR_KAFKA_SASL_USERNAME`, `INSIEDR_KAFKA_SASL_PASSWORD` | Credentials for a SASL-enabled listener. |
| `INSIEDR_REDIS_URL` | Same Redis instance and database across all API replicas for response correlation. |

Align broker/topic message limits and replica fetch limits with the client's 32 MiB cap. Grant the application access to produce and consume its telemetry topic and join its assigned group, including the broker authorization required for idempotent writes. For a replicated deployment, set the replication factor and minimum in-sync replicas according to its failure tolerance. Use the shared PostgreSQL adapter across replicas. The optional SQLite journal remains a single-owner configuration.

## Verification and recovery

- Probe `/api/health/ready` for database, Kafka topic and Redis reachability. The backend's internal metrics endpoint exposes `kafka_published_batches_total`, `kafka_consumed_batches_total`, `kafka_consumer_retries_total`, `kafka_receipt_timeouts_total` and `kafka_publish_failures_total` as activity occurs.
- Inspect consumer lag with the command below. An unreadable record or a transient storage failure pauses the affected partition at its failed offset. Logs identify the partition, offset and error class. Restore the matching key, database or Redis connection so the consumer can retry.
- CI starts Kafka, Redis and PostgreSQL and exercises the real client, storage outage and recovery, duplicate handling, the PostgreSQL outbox, legacy encrypted logs, HTTP batches and WebSocket frames. The local fault tests in `tests/test_kafka_buffer.py` also run with a captured producer and an in-memory Redis test double.
- On an isolated host with representative HDD performance, use `scripts/loadtest_500_endpoints.py` in batch mode with 500 agents and `--with-soc-queries`. Supply the harness's test credentials and use the staging endpoint. Compare direct and Kafka runs with identical input. Record ACK p95/p99, timeouts, consumer lag, disk utilization, memory, dashboard query latency and time to drain after recovery. Verify acknowledged batch IDs against durable storage and follow their outbox entries through to ClickHouse.

```sh
docker compose -f docker-compose.yml -f docker-compose.kafka.yml exec kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server kafka:9092 --describe --group insiedr-storage-v1
```

For a planned rollback, quiesce agent ingress at the proxy, let in-flight requests finish, and keep the Kafka-enabled backend consuming until every partition shows zero lag. Launch the backend with the base Compose file and an empty `INSIEDR_KAFKA_BOOTSTRAP_SERVERS`. Resume agent ingress and verify a test batch. Keep the broker volume and secret available for recovery. For a key rotation, drain before switching and start a new topic with the new key so retained ciphertext remains replayable with its original key.
