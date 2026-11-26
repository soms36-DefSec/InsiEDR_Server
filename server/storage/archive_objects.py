"""S3 archive I/O and a bounded, encrypted, restart-safe upload spool."""
from __future__ import annotations

import base64
from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ArchiveUnavailable(RuntimeError):
    """The archive cannot safely complete its current operation."""


class UploadSpool:
    def __init__(self, path, key, max_bytes):
        if len(key) != 32 or max_bytes <= 0:
            raise ValueError("SDS spool requires a 32-byte key and a positive byte limit")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.cipher = AESGCM(key)
        self.max_bytes = max_bytes
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("""CREATE TABLE IF NOT EXISTS pending (
                          key TEXT PRIMARY KEY, body BLOB NOT NULL)""")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            yield db

    def put(self, key, body):
        nonce = os.urandom(12)
        sealed = nonce + self.cipher.encrypt(nonce, body, key.encode())
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM pending WHERE key=?", (key,)).fetchone():
                return
            used = db.execute("SELECT COALESCE(SUM(length(body)),0) FROM pending").fetchone()[0]
            if used + len(sealed) > self.max_bytes:
                raise ArchiveUnavailable("Archive retry spool is full; source retained")
            db.execute("INSERT INTO pending VALUES (?,?)", (key, sealed))

    def get(self, key):
        with self.connection() as db:
            item = db.execute("SELECT body FROM pending WHERE key=?", (key,)).fetchone()
        if item is None:
            return None
        sealed = item[0]
        return self.cipher.decrypt(sealed[:12], sealed[12:], key.encode())

    def remove(self, key):
        with self.connection() as db:
            db.execute("DELETE FROM pending WHERE key=?", (key,))

    def stats(self):
        with self.connection() as db:
            count, size = db.execute("SELECT COUNT(*),COALESCE(SUM(length(body)),0) FROM pending").fetchone()
        return {"pending": count, "bytes": size, "max_bytes": self.max_bytes}


class S3ArchiveObjects:
    def __init__(self, client, bucket, prefix, spool):
        self.client = client
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.spool = spool
        if not self.bucket or not self.prefix:
            raise ValueError("SDS requires an archive bucket and a nonempty prefix")

    def key(self, day, ordinal, data):
        return f"{self.prefix}/{day}/{ordinal}-{hashlib.sha256(data).hexdigest()}.zlib"

    def get(self, key, max_bytes):
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
            with closing(response["Body"]) as stream:
                if response["ContentLength"] > max_bytes:
                    raise ValueError("SDS archive object exceeds the compressed byte budget")
                body = stream.read(max_bytes + 1)
            if len(body) != response["ContentLength"] or len(body) > max_bytes:
                raise ValueError("SDS archive object size does not match its metadata")
            return body
        except Exception as exc:
            raise ArchiveUnavailable("SDS archive read unavailable or invalid") from exc

    def put_verified(self, key, data, verify):
        try:
            queued = self.spool.get(key)
        except Exception as exc:
            raise ArchiveUnavailable("Archive retry spool cannot be read; source retained") from exc
        if queued is not None and queued != data:
            raise ArchiveUnavailable("Archive queued bytes do not match the current source")
        try:
            # Keys contain the digest of the compressed bytes. A repeat PUT
            # replaces only an identical body, including after an ambiguous timeout.
            self.client.put_object(Bucket=self.bucket, Key=key, Body=queued if queued is not None else data,
                                   ContentType="application/zlib")
            remote = self.get(key, len(data))
            if remote != data:
                raise ArchiveUnavailable("SDS readback differs from the uploaded bytes")
            verify(remote)
        except Exception as exc:
            try:
                self.spool.put(key, data)
            except (OSError, sqlite3.Error) as spool_error:
                raise ArchiveUnavailable("Archive retry spool unavailable; source retained") from spool_error
            raise ArchiveUnavailable("SDS upload or readback failed; source retained for retry") from exc
        try:
            self.spool.remove(key)
        except (OSError, sqlite3.Error) as exc:
            raise ArchiveUnavailable("Archive retry spool cannot be updated; source retained") from exc

    def delete_many(self, keys):
        try:
            response = self.client.delete_objects(
                Bucket=self.bucket, Delete={"Objects": [{"Key": key} for key in keys], "Quiet": False},
            )
        except Exception as exc:
            raise ArchiveUnavailable("SDS archive deletion deferred") from exc
        errors = {item["Key"] for item in response.get("Errors", [])}
        confirmed = {item["Key"] for item in response.get("Deleted", [])}
        return [key for key in keys if key in confirmed and key not in errors]


def objects_from_environment():
    mode = os.environ.get("INSIEDR_ARCHIVE_BACKEND", "postgres")
    if mode == "postgres":
        return None
    if mode != "s3":
        raise ValueError("INSIEDR_ARCHIVE_BACKEND must be postgres or s3")
    import boto3
    from botocore.config import Config

    key = base64.b64decode(os.environ["INSIEDR_SDS_QUEUE_KEY"], validate=True)
    client = boto3.client(
        "s3", endpoint_url=os.environ.get("INSIEDR_SDS_ENDPOINT") or None,
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
        config=Config(connect_timeout=2, read_timeout=3,
                      retries={"mode": "standard", "total_max_attempts": 2},
                      s3={"addressing_style": os.environ.get("INSIEDR_SDS_ADDRESSING_STYLE", "path")},
                      request_checksum_calculation="when_required",
                      response_checksum_validation="when_required"),
    )
    spool = UploadSpool(os.environ.get("INSIEDR_SDS_QUEUE_PATH", "data/sds/queue.sqlite3"),
                        key, int(os.environ.get("INSIEDR_SDS_QUEUE_MAX_BYTES", str(512 * 1024**2))))
    return S3ArchiveObjects(client, os.environ["INSIEDR_SDS_ARCHIVE_BUCKET"],
                            os.environ.get("INSIEDR_SDS_ARCHIVE_PREFIX", "telemetry-archive/v1"), spool)
