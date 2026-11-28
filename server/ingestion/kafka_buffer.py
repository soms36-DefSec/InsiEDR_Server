"""Kafka transport for authenticated ingestion. Storage owns the agent ACK."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
import time
import uuid
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.ingestion.decompression import decompress_bytes_bounded
from server.monitoring.ingestion_metrics import ingestion_metrics

logger = logging.getLogger(__name__)
TOPIC = "insiedr.telemetry.v1"
GROUP = "insiedr-storage-v1"
RECORD_LIMIT = 32 * 1024 * 1024
ACK_SECONDS = 10


def _persist(storage, kind, envelope, payload, tenant):
    if kind == "batch":
        from server.api.ingestion import persist_batch
        return persist_batch(storage, envelope, payload)
    if kind == "legacy":
        from server.api.ingest import persist_legacy
        return persist_legacy(storage, envelope, payload, tenant)
    raise RuntimeError("unknown Kafka ingestion record format")


def submit_telemetry(state, storage, kind, envelope, payload, tenant):
    buffer = getattr(state, "kafka_buffer", None)
    if buffer is None:
        if os.environ.get("INSIEDR_KAFKA_BOOTSTRAP_SERVERS", "").strip():
            raise RuntimeError("Kafka ingestion has not started")
        return _persist(storage, kind, envelope, payload, tenant)
    return buffer.submit(kind, envelope, payload, tenant)


class KafkaBuffer:
    def __init__(self, storage, producer, consumer_factory, redis, key, topic=TOPIC):
        self.topic = topic
        self.storage = storage
        self.producer = producer
        self.consumer_factory = consumer_factory
        self.redis = redis
        self.cipher = AESGCM(key)
        self.encoders = threading.BoundedSemaphore(2)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="kafka-ingest", daemon=True)
        # E2: partition -> monotonic time of the first failed delivery since its last success.
        self._paused_since = {}

    @classmethod
    def from_environment(cls, storage):
        brokers = os.environ.get("INSIEDR_KAFKA_BOOTSTRAP_SERVERS", "").strip()
        if not brokers:
            return None

        from confluent_kafka import Consumer, Producer
        from redis import Redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry
        from server.config import config

        if storage is None or not config.redis_url:
            raise RuntimeError("Kafka ingestion requires configured storage and INSIEDR_REDIS_URL")
        try:
            key = base64.b64decode(os.environ.get("INSIEDR_KAFKA_RECORD_KEY", ""), validate=True)
            if len(key) != 32:
                raise ValueError()
        except ValueError:
            raise ValueError("INSIEDR_KAFKA_RECORD_KEY must encode 32 bytes in base64") from None

        common = {
            "bootstrap.servers": brokers,
            "allow.auto.create.topics": False,
            "socket.timeout.ms": 5000,
            "security.protocol": os.environ.get("INSIEDR_KAFKA_SECURITY_PROTOCOL", "plaintext"),
        }
        for setting in ("ssl.ca.location", "ssl.certificate.location", "ssl.key.location",
                        "sasl.mechanism", "sasl.username", "sasl.password"):
            value = os.environ.get("INSIEDR_KAFKA_" + setting.upper().replace(".", "_"))
            if value:
                common[setting] = value
        producer = Producer({
            **common, "enable.idempotence": True, "acks": "all",
            "delivery.timeout.ms": ACK_SECONDS * 1000, "request.timeout.ms": 5000,
            "linger.ms": 2,
            "message.max.bytes": RECORD_LIMIT, "queue.buffering.max.kbytes": 32768,
        })
        consumer_config = {
            **common, "group.id": os.environ.get("INSIEDR_KAFKA_GROUP", GROUP), "auto.offset.reset": "earliest",
            "session.timeout.ms": 10000,
            "enable.auto.commit": False, "enable.auto.offset.store": False,
            "fetch.message.max.bytes": RECORD_LIMIT, "queued.max.messages.kbytes": 32768,
        }
        redis = Redis.from_url(config.redis_url, socket_connect_timeout=2,
                               socket_timeout=ACK_SECONDS + 2, retry=Retry(NoBackoff(), 0))
        return cls(storage, producer, lambda: Consumer(consumer_config), redis, key,
                   os.environ.get("INSIEDR_KAFKA_TOPIC", TOPIC))

    def ready(self):
        if not self.thread.is_alive():
            return False
        try:
            metadata = self.producer.list_topics(self.topic, timeout=1)
            topic = metadata.topics.get(self.topic)
            return bool(topic and not topic.error and topic.partitions and self.redis.ping())
        except Exception:
            return False

    def start(self):
        self.thread.start()

    def close(self):
        self.stopping.set()
        if self.thread.is_alive():
            self.thread.join()
        self.producer.flush(ACK_SECONDS)
        self.redis.close()

    def submit(self, kind, envelope, payload, tenant):
        from server.api.ingest import IngestError

        correlation = uuid.uuid4().hex
        routing_key = hashlib.sha256(json.dumps([tenant, payload["agent_id"]]).encode()).digest()
        delivered = threading.Event()
        failures = []

        def delivery_report(error, message):
            if error is not None:
                failures.append(error)
            delivered.set()

        deadline = time.monotonic() + ACK_SECONDS
        if not self.encoders.acquire(timeout=0.25):
            raise RuntimeError("Kafka serialization is busy")
        try:
            raw = json.dumps([correlation, kind, tenant, envelope, payload],
                             separators=(",", ":"), ensure_ascii=False).encode()
            if len(raw) > RECORD_LIMIT:
                raise ValueError("validated telemetry exceeds Kafka record limit")
            nonce = os.urandom(12)
            value = nonce + self.cipher.encrypt(nonce, zlib.compress(raw, level=1), self.topic.encode() + routing_key)
            if len(value) + 1024 > RECORD_LIMIT:
                raise ValueError("encrypted telemetry exceeds Kafka record limit")
            self.producer.produce(self.topic, key=routing_key, value=value, on_delivery=delivery_report)
        except BufferError:
            ingestion_metrics.inc("kafka_publish_failures_total")
            raise
        finally:
            self.encoders.release()
        del raw, value
        while not delivered.is_set() and time.monotonic() < deadline:
            self.producer.poll(0.05)
        if failures or not delivered.is_set():
            ingestion_metrics.inc("kafka_publish_failures_total")
            raise RuntimeError("Kafka delivery unconfirmed")
        ingestion_metrics.inc("kafka_published_batches_total")
        remaining = deadline - time.monotonic()
        receipt = self.redis.blpop("insiedr:kafka:reply:" + correlation, timeout=remaining) if remaining > 0 else None
        if receipt is None:
            ingestion_metrics.inc("kafka_receipt_timeouts_total")
            raise RuntimeError("Kafka storage confirmation timed out")
        result = json.loads(receipt[1])
        if "invalid" in result:
            raise ValueError(result["invalid"])
        if "status" in result:
            raise IngestError(result["error"], status_code=result["status"])
        return result["inserted"]

    def _deliver(self, message):
        from server.api.ingest import IngestError

        data = message.value()
        compressed = self.cipher.decrypt(data[:12], data[12:], self.topic.encode() + message.key())
        raw = decompress_bytes_bounded(compressed, "deflate", RECORD_LIMIT)
        correlation, kind, tenant, envelope, payload = json.loads(raw)
        try:
            inserted = _persist(self.storage, kind, envelope, payload, tenant)
            reply = {"inserted": inserted}
        except ValueError as exc:
            reply = {"invalid": str(exc)}
        except IngestError as exc:
            if exc.status_code >= 500:
                raise
            reply = {"status": exc.status_code, "error": str(exc)}
        # One atomic, expiring response, even if the originating API worker exited.
        key = "insiedr:kafka:reply:" + correlation
        with self.redis.pipeline(transaction=True) as tx:
            tx.rpush(key, json.dumps(reply))
            tx.expire(key, 60)
            tx.execute()

    def _consume(self, consumer):
        from confluent_kafka import TopicPartition

        retries = {}

        def revoked(_consumer, partitions):
            for partition in partitions:
                retries.pop((partition.topic, partition.partition), None)
                self._paused_since.pop((partition.topic, partition.partition), None)

        consumer.subscribe([self.topic], on_revoke=revoked)
        while not self.stopping.is_set():
            for location, (offset, resume_at) in list(retries.items()):
                if time.monotonic() >= resume_at:
                    partition = TopicPartition(*location, offset)
                    consumer.seek(partition)
                    consumer.resume([partition])
                    del retries[location]
            processed = 0
            for index in range(32):
                message = consumer.poll(0.25 if index == 0 else 0)
                if message is None:
                    break
                if message.error():
                    raise RuntimeError(str(message.error()))
                location = (message.topic(), message.partition())
                if location not in retries:
                    try:
                        self._deliver(message)
                    except Exception as exc:
                        logger.warning("Kafka partition %d paused at offset %d (%s)",
                                       message.partition(), message.offset(), type(exc).__name__)
                        ingestion_metrics.inc("kafka_consumer_retries_total")
                        consumer.pause([TopicPartition(*location)])
                        retries[location] = (message.offset(), time.monotonic() + 2)
                        self._paused_since.setdefault(location, time.monotonic())
                    else:
                        consumer.store_offsets(message=message)
                        self._paused_since.pop(location, None)
                        processed += 1
                if self.stopping.is_set():
                    break
            self._publish_pause_gauges()
            if processed:
                offsets = consumer.commit(asynchronous=False)
                if any(partition.error for partition in offsets):
                    raise RuntimeError("Kafka offset commit failed")
                ingestion_metrics.inc("kafka_consumed_batches_total", processed)

    def _publish_pause_gauges(self):
        """E2: partitions stuck in the pause/retry loop, and the longest stall, for alerting."""
        now = time.monotonic()
        stalls = [now - since for since in self._paused_since.values()]
        ingestion_metrics.set_gauge("kafka_paused_partitions", len(stalls))
        ingestion_metrics.set_gauge("kafka_paused_max_seconds", max(stalls, default=0.0))

    def _run(self):
        while not self.stopping.is_set():
            consumer = None
            try:
                consumer = self.consumer_factory()
                self._consume(consumer)
            except Exception as exc:
                # Resume at committed offsets. Logging payloads or keys would leak telemetry.
                logger.warning("Kafka ingestion worker retry (%s)", type(exc).__name__)
                ingestion_metrics.inc("kafka_consumer_retries_total")
            finally:
                if consumer is not None:
                    consumer.close()
            self.stopping.wait(1)
