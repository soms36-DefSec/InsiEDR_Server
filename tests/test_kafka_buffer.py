"""Failure boundaries at the Kafka -> durable storage handoff."""
import os
import sys
from collections import namedtuple
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from unittest.mock import Mock

import fakeredis
import pytest
from cryptography.exceptions import InvalidTag

from server.ingestion import kafka_buffer
from server.ingestion.kafka_buffer import KafkaBuffer
from tests.test_batch_ingestion import _make_batch_dict, batch_app


class CaptureProducer:
    def __init__(self):
        self.messages = Queue()

    def produce(self, topic, key, value, on_delivery):
        message = Mock()
        message.key.return_value = key
        message.value.return_value = value
        self.messages.put(message)
        on_delivery(None, message)


def test_enabled_ingestion_without_worker_cannot_bypass_kafka(monkeypatch):
    monkeypatch.setenv("INSIEDR_KAFKA_BOOTSTRAP_SERVERS", "broker:9092")
    storage = Mock()
    with pytest.raises(RuntimeError, match="has not started"):
        kafka_buffer.submit_telemetry(None, storage, "batch", {}, {}, "tenant")
    storage.store_raw_payload.assert_not_called()


@pytest.fixture
def buffered(batch_app, monkeypatch):
    client, _, storage = batch_app
    producer = CaptureProducer()
    buffer = KafkaBuffer(storage, producer, None, fakeredis.FakeRedis(), os.urandom(32))
    monkeypatch.setattr(client.app.state, "kafka_buffer", buffer)
    reg = client.post("/api/v1/agent/register", json={"endpoint_id": "ep-kafka", "hostname": "test-host"},
                      headers={"X-Enrollment-Token": "enroll-secret-123"})
    assert reg.status_code == 200
    headers = {"Authorization": "Bearer " + reg.json()["agent_token"]}
    return client, headers, buffer


def test_http_waits_for_storage_and_handles_redelivery(buffered):
    client, headers, buffer = buffered
    batch = _make_batch_dict(endpoint_id="ep-kafka")
    assert client.post("/api/v1/ingest/batch", json=batch).status_code == 401
    assert buffer.producer.messages.empty()
    with ThreadPoolExecutor() as pool:
        for duplicate in (False, True):
            response = pool.submit(client.post, "/api/v1/ingest/batch", json=batch, headers=headers)
            message = buffer.producer.messages.get(timeout=3)
            assert not response.done()
            assert b"ep-kafka" not in message.value()
            assert b"alice" not in message.value()
            buffer._deliver(message)
            result = response.result(timeout=3)
            assert result.status_code == 202
            assert result.json()["duplicate"] is duplicate
            assert result.json()["accepted_events"] == len(batch["events"])
            # Crash after storage commit, before Kafka offset commit.
            buffer._deliver(message)
        assert len(buffer.storage.journal.pending()) == 1
        batch["events"][0]["payload"]["changed"] = True
        conflict = pool.submit(client.post, "/api/v1/ingest/batch", json=batch, headers=headers)
        buffer._deliver(buffer.producer.messages.get(timeout=3))
        assert conflict.result(timeout=3).status_code == 409


def test_ws_storage_outage_and_recovery(buffered, monkeypatch):
    client, headers, buffer = buffered
    monkeypatch.setattr(kafka_buffer, "ACK_SECONDS", 0.4)
    batch = _make_batch_dict(endpoint_id="ep-kafka")
    with client.websocket_connect("/ws/ingest", headers=headers) as ws:
        ws.send_json(batch)
        message = buffer.producer.messages.get(timeout=3)
        with monkeypatch.context() as patch:
            patch.setattr(buffer.storage, "store_raw_payload", Mock(side_effect=OSError("offline")))
            with pytest.raises(OSError):
                buffer._deliver(message)
            assert not buffer.redis.keys("insiedr:kafka:reply:*")
            assert ws.receive_json()["status_code"] == 503
        buffer._deliver(message)
        ws.send_json(batch)
        buffer._deliver(buffer.producer.messages.get(timeout=3))
        result = ws.receive_json()
        assert result["duplicate"] and result["batch_id"] == batch["batch_id"]
        assert len(buffer.storage.journal.pending()) == 1


def test_encrypted_protobuf_legacy_and_ws_routes(buffered, batch_app):
    from server.ingestion.models import TelemetryBatch
    from server.proto.codec import telemetry_batch_model_to_proto_bytes
    from shared.protocol import INGEST_PROTOBUF_CONTENT_TYPE
    from tests.test_protobuf_ingest import _encrypt_wire_proto, _make_all_events_batch_dict

    client, headers, buffer = buffered
    _, aes_key, _ = batch_app
    batch = _make_all_events_batch_dict(endpoint_id="ep-kafka")
    wire = _encrypt_wire_proto(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch)),
                               aes_key, batch["batch_id"], compression="zstd")
    with ThreadPoolExecutor() as pool:
        result = pool.submit(client.post, "/api/v1/logs", content=wire, headers={
            **headers, "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE,
            "X-Crypto-Scheme": "aes-256-gcm", "X-Protocol-Version": "2.0",
            "X-Agent-ID": "ep-kafka", "X-Key-ID": "v1", "X-Payload-ID": batch["batch_id"],
        })
        legacy_record = buffer.producer.messages.get(timeout=3)
        buffer._deliver(legacy_record)
        assert result.result(timeout=3).status_code == 202
    batch = _make_all_events_batch_dict(endpoint_id="ep-kafka", seq_start=8)
    wire = _encrypt_wire_proto(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch)),
                               aes_key, batch["batch_id"], compression="zstd")
    with client.websocket_connect("/api/v1/ingest/ws", headers=headers) as ws:
        ws.send_bytes(wire)
        ws_record = buffer.producer.messages.get(timeout=3)
        assert ws_record.key() == legacy_record.key()
        buffer._deliver(ws_record)
        ack = ws.receive_json()
        assert ack["batch_id"] == batch["batch_id"] and ack["accepted_events"] == 7


def test_queue_full_and_invalid_ciphertext(buffered, monkeypatch):
    client, headers, buffer = buffered
    batch = _make_batch_dict(endpoint_id="ep-kafka")
    with monkeypatch.context() as patch:
        patch.setattr(buffer.producer, "produce", Mock(side_effect=BufferError("full")))
        response = client.post("/api/v1/ingest/batch", json=batch, headers=headers)
        assert response.status_code == 503 and "retry-after" in response.headers
    with ThreadPoolExecutor() as pool:
        response = pool.submit(client.post, "/api/v1/ingest/batch", json=batch, headers=headers)
        message = buffer.producer.messages.get(timeout=3)
        original = message.value()
        message.value.return_value = original[:-1] + bytes([original[-1] ^ 1])
        with pytest.raises(InvalidTag):
            buffer._deliver(message)
        assert not buffer.storage.journal.pending()
        message.value.return_value = original
        buffer._deliver(message)
        assert response.result(timeout=3).status_code == 202


def test_failed_partition_retries_same_offset_while_healthy_partition_commits(monkeypatch):
    # Exercise the poll/seek/commit loop without a broker or native extension.
    topic_partition = namedtuple("TopicPartition", "topic partition offset", defaults=[-1])
    monkeypatch.setitem(sys.modules, "confluent_kafka", SimpleNamespace(TopicPartition=topic_partition))
    consumer = Mock()
    buffer = KafkaBuffer(None, None, None, None, os.urandom(32))
    messages = []
    for partition in (0, 1):
        message = Mock()
        message.topic.return_value = kafka_buffer.TOPIC
        message.partition.return_value = partition
        message.offset.return_value = 41
        message.error.return_value = None
        messages.append(message)
    pending = list(messages)
    consumer.poll.side_effect = lambda timeout: pending.pop(0) if pending else None
    clock = iter(range(1000))
    monkeypatch.setattr(kafka_buffer, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    committed = []
    stored = []
    consumer.store_offsets.side_effect = lambda message: stored.append((message.partition(), message.offset()))
    def commit(asynchronous):
        assert not asynchronous
        committed.extend(stored)
        stored.clear()
        return []
    consumer.commit.side_effect = commit
    def seek(partition):
        assert committed == [(1, 41)]
        assert partition == topic_partition(kafka_buffer.TOPIC, 0, 41)
        pending.append(messages[0])
    consumer.seek.side_effect = seek

    attempts = []
    def deliver(message):
        attempts.append(message.partition())
        if attempts == [0]:
            raise OSError("offline")
        if len(attempts) == 3:
            buffer.stopping.set()
    monkeypatch.setattr(buffer, "_deliver", deliver)
    buffer._consume(consumer)
    assert attempts == [0, 1, 0]
    assert committed == [(1, 41), (0, 41)]
    consumer.pause.assert_called_once()
    consumer.resume.assert_called_once()


@pytest.mark.skipif(not os.getenv("INSIEDR_KAFKA_TEST_PG_DSN"), reason="requires disposable Kafka, Redis and PostgreSQL")
def test_live_broker_recovers_storage_and_writes_one_outbox_row(monkeypatch):
    from server.ingestion.models import TelemetryBatch, batch_to_internal_payload
    from server.storage.hybrid_storage import HybridStorage
    from server.storage.postgres_storage import PostgresStorage

    pg = PostgresStorage(os.environ["INSIEDR_KAFKA_TEST_PG_DSN"])
    storage = HybridStorage(pg)
    buffer = KafkaBuffer.from_environment(storage)
    assert buffer is not None
    model = TelemetryBatch.model_validate(_make_batch_dict(endpoint_id="ep-kafka-live"))
    payload = batch_to_internal_payload(model)
    payload.update(tenant_id="default", _preserve_event_ids=True)
    envelope = {"payload_id": payload["payload_id"], "created_at": payload["collected_at"],
                "scheme": "tls-batch-v1", "ciphertext": "live-digest"}
    write = storage.store_raw_payload
    attempts = []

    def recover(envelope, payload):
        attempts.append(payload["payload_id"])
        if len(attempts) == 1:
            raise OSError("temporary storage failure")
        return write(envelope, payload)

    monkeypatch.setattr(storage, "store_raw_payload", recover)
    try:
        pg.ensure_migrations()
        buffer.start()
        assert buffer.submit("batch", envelope, payload, "default") is True
        assert len(attempts) == 2
        assert buffer.submit("batch", envelope, payload, "default") is False
        with pg.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM raw_payloads WHERE payload_id=%s", (payload["payload_id"],))
            assert cur.fetchone()[0] == 1
            cur.execute("SELECT count(*) FROM clickhouse_outbox WHERE record_json->'payload'->>'payload_id'=%s",
                        (payload["payload_id"],))
            assert cur.fetchone()[0] == 1
    finally:
        buffer.close()
        storage.close()
