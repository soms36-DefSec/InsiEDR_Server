from datetime import datetime, timedelta, timezone
from io import BytesIO
from types import SimpleNamespace

import pytest

from server.storage.archive_objects import ArchiveUnavailable, S3ArchiveObjects, UploadSpool
from server.storage.clickhouse_tiering import configure_tiering, has_safe_ttl, move_ttl
from tests.test_ram_telemetry import archive, archived_source


class FakeS3:
    def __init__(self):
        self.bodies = {}
        self.offline = False
        self.fail_read = False

    def put_object(self, *, Key, Body, **_):
        if self.offline:
            raise OSError("offline")
        self.bodies[Key] = Body

    def get_object(self, *, Key, **_):
        if self.offline or self.fail_read:
            raise OSError("offline")
        body = self.bodies[Key]
        return {"Body": BytesIO(body), "ContentLength": len(body)}

    def delete_objects(self, *, Delete, **_):
        if self.offline:
            raise OSError("offline")
        for item in Delete["Objects"]:
            self.bodies.pop(item["Key"], None)
        return {"Deleted": Delete["Objects"]}


def make_objects(tmp_path, client, max_bytes=1_000_000):
    spool = UploadSpool(tmp_path / "queue.sqlite3", bytes(range(32)), max_bytes)
    return S3ArchiveObjects(client, "archive", "chunks", spool)


def test_sds_failure_retains_source_and_retries_after_restart(archive, tmp_path):
    client = FakeS3()
    archive.objects = make_objects(tmp_path, client)
    source, day = archived_source()
    client.fail_read = True  # The server received PUT but verification GET failed.
    with pytest.raises(ArchiveUnavailable):
        archive.archive_day(source, day)
    assert source.dropped == []
    assert archive.pg.db.execute("SELECT count(*) FROM telemetry_archive_chunks").fetchone() == (0,)
    assert archive.objects.spool.stats()["pending"] == 1
    original_key, body = next(iter(client.bodies.items()))
    assert body not in (tmp_path / "queue.sqlite3").read_bytes()

    client.fail_read = False
    archive.objects = make_objects(tmp_path, client)
    assert archive.archive_day(source, day)
    assert source.dropped == [day]
    assert archive.objects.spool.stats()["pending"] == 0
    assert archive.pg.db.execute("SELECT count(data) FROM telemetry_archive_chunks").fetchone() == (0,)
    assert original_key in client.bodies
    assert len(list(archive.iter_rows())) == 5

    client.offline = True
    with pytest.raises(ArchiveUnavailable):
        list(archive.iter_rows())


def test_sds_spool_full_still_retains_source(archive, tmp_path):
    client = FakeS3()
    client.offline = True
    archive.objects = make_objects(tmp_path, client, max_bytes=1)
    source, day = archived_source()
    with pytest.raises(ArchiveUnavailable, match="spool is full"):
        archive.archive_day(source, day)
    assert source.count_day(day) == 5 and not source.dropped


def test_incomplete_day_uses_retained_source_during_sds_outage(archive, tmp_path):
    client = FakeS3()
    archive.objects = make_objects(tmp_path, client)
    source, day = archived_source()
    ticks = iter([True, False])
    assert archive.archive_day(source, day, continue_work=lambda: next(ticks)) is False
    assert len(client.bodies) == 1
    client.offline = True
    filters = {"start_time": day + "T00:00:00+00:00", "end_time": day + "T23:59:59+00:00"}
    assert archive.query(filters, datetime.now(timezone.utc).isoformat(), 100) == []
    assert source.count_day(day) == 5 and not source.dropped


def test_verified_migration_and_retryable_object_expiry(archive, tmp_path):
    source, day = archived_source()
    archive.archive_day(source, day)
    original = list(archive.iter_rows())
    client = FakeS3()
    archive.objects = make_objects(tmp_path, client)
    assert archive.migrate_legacy(limit=1) == 1
    assert list(archive.iter_rows()) == original  # Mixed legacy and remote reads.
    client.fail_read = True
    with pytest.raises(ArchiveUnavailable):
        archive.migrate_legacy()
    assert archive.pg.db.execute("SELECT count(data) FROM telemetry_archive_chunks").fetchone() == (2,)

    client.fail_read = False
    assert archive.migrate_legacy() == 2
    assert archive.migrate_legacy() == 0
    assert list(archive.iter_rows()) == original
    client.offline = True
    cutoff = datetime.now(timezone.utc) - timedelta(days=10)
    with pytest.raises(ArchiveUnavailable):
        archive.expire(cutoff)
    assert archive.pg.db.execute("SELECT count(*) FROM telemetry_archive_object_deletions").fetchone() == (3,)
    client.offline = False
    archive.expire(cutoff)
    assert not client.bodies
    assert archive.pg.db.execute("SELECT count(*) FROM telemetry_archive_object_deletions").fetchone() == (0,)


def test_expiry_retries_unconfirmed_keys(archive, tmp_path, monkeypatch):
    client = FakeS3()
    archive.objects = make_objects(tmp_path, client)
    source, day = archived_source()
    archive.archive_day(source, day)
    first, failed, omitted = sorted(client.bodies)
    cutoff = datetime.now(timezone.utc) - timedelta(days=10)

    def partial_delete(*, Delete, **_):
        assert Delete["Quiet"] is False
        del client.bodies[first]
        return {"Deleted": [{"Key": first}], "Errors": [{"Key": failed, "Code": "InternalError"}]}

    with monkeypatch.context() as patch:
        patch.setattr(client, "delete_objects", partial_delete)
        with pytest.raises(ArchiveUnavailable, match="still pending"):
            archive.expire(cutoff)
    pending = archive.pg.db.execute("SELECT object_key FROM telemetry_archive_object_deletions")
    assert {row[0] for row in pending} == {failed, omitted}

    archive.expire(cutoff)
    assert not client.bodies
    assert archive.pg.db.execute("SELECT count(*) FROM telemetry_archive_object_deletions").fetchone() == (0,)


class FakeClickHouse:
    def __init__(self, definition):
        self.definition = definition
        self.commands = []

    def query(self, query):
        if "storage_policies" in query:
            return SimpleNamespace(result_rows=[("default",), ("cold",)])
        return SimpleNamespace(result_rows=[("server_telemetry_v3", "default", self.definition)])

    def command(self, sql, **options):
        self.commands.append((sql, options))


def test_tiering_preserves_v3_source_deletion_gate():
    client = FakeClickHouse("CREATE TABLE server_telemetry_v3 (...) ENGINE=ReplacingMergeTree")
    assert configure_tiering(client) == ["server_telemetry_v3"]
    assert client.commands[-1] == (
        "ALTER TABLE server_telemetry_v3 MODIFY TTL " + move_ttl("received_at"),
        {"settings": {"materialize_ttl_after_modify": 0}},
    )
    assert has_safe_ttl("TTL " + move_ttl("received_at"))
    assert not has_safe_ttl("TTL " + move_ttl("received_at") + ", received_at + INTERVAL 90 DAY DELETE")
    with pytest.raises(RuntimeError, match="custom policy or TTL"):
        configure_tiering(FakeClickHouse("TTL toDateTime(received_at) + toIntervalDay(90) DELETE"))
