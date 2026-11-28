"""Discover, validate and record the model folder at ``INSIEDR_MODEL_DIR``.

Discovery never raises: a missing or broken model is recorded with
``status = missing | invalid`` and a reason, and the server keeps running.
Only one model folder is active at a time (the one ``INSIEDR_MODEL_DIR`` points to).
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path, PurePosixPath
import threading
from typing import Any

from server.models.manifest import ModelManifest, parse_manifest

logger = logging.getLogger("insiedr.models.registry")

MODEL_DIR_ENV = "INSIEDR_MODEL_DIR"
MANIFEST_FILE = "model.json"
PACKAGE_MANIFEST_FILE = "PACKAGE_MANIFEST.json"
_CHUNK = 1 << 20


def default_model_dir() -> Path:
    configured = os.environ.get(MODEL_DIR_ENV, "").strip()
    if configured:
        return Path(configured)
    repo_model = Path(__file__).resolve().parents[2] / "model"
    return repo_model if repo_model.is_dir() else Path("/app/model")


@dataclass(frozen=True)
class DiscoveryResult:
    model_dir: str
    status: str  # valid | invalid | missing
    discovered_at: datetime
    manifest: ModelManifest | None = None
    manifest_hash: str | None = None
    error: str | None = None
    package_verified: bool | None = None  # None: no PACKAGE_MANIFEST.json to check
    last_run_at: datetime | None = None
    last_run_status: str | None = None

    @property
    def name(self) -> str:
        return self.manifest.name if self.manifest else ""

    @property
    def version(self) -> str:
        return self.manifest.version if self.manifest else ""

    def to_dict(self) -> dict[str, Any]:
        """API-safe summary (no absolute paths beyond the configured folder)."""
        m = self.manifest
        data: dict[str, Any] = {
            "status": self.status,
            "model_dir": self.model_dir,
            "name": self.name or None,
            "version": self.version or None,
            "contract_version": m.contract_version if m else None,
            "manifest_hash": self.manifest_hash,
            "package_verified": self.package_verified,
            "error": self.error,
            "discovered_at": self.discovered_at.isoformat(),
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "last_run_status": self.last_run_status,
        }
        if m is not None:
            out = m.output_schema
            data.update(
                description=m.description,
                cadence=m.cadence,
                entrypoint=m.entrypoint,
                min_history_days=m.min_history_days,
                max_runtime_seconds=m.max_runtime_seconds,
                feature_contract_version=m.input_schema.feature_contract_version,
                features=list(m.input_schema.feature_names),
                classes=list(out.classes),
                primary_score=out.primary_score,
                scores=[s.model_dump() for s in out.scores],
                anomaly_thresholds=dict(out.anomaly_thresholds),
                outputs=m.outputs.files(),
                detector=m.detector.model_dump(),
            )
        return data


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _inside(root: Path, rel: str) -> Path | None:
    if not isinstance(rel, str) or not rel or "\\" in rel or ":" in rel:
        return None
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts:
        return None
    return root.joinpath(*pure.parts)


def verify_package_manifest(model_dir: Path) -> str | None:
    """Return None when every listed file matches its size and sha256, else a reason.

    Files not listed are allowed (``model.json`` is usually added after packaging).
    """
    path = model_dir / PACKAGE_MANIFEST_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return f"{PACKAGE_MANIFEST_FILE} is unreadable: {type(exc).__name__}"
    entries = data.get("files") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        return f"{PACKAGE_MANIFEST_FILE} has no 'files' list"
    problems: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            problems.append("malformed entry")
            continue
        rel = entry.get("path")
        target = _inside(model_dir, rel)
        if target is None:
            problems.append(f"{rel!r}: unsafe path")
        elif not target.is_file():
            problems.append(f"{rel}: missing")
        elif "bytes" in entry and target.stat().st_size != entry["bytes"]:
            problems.append(f"{rel}: size mismatch")
        elif _sha256(target) != str(entry.get("sha256", "")).lower():
            problems.append(f"{rel}: sha256 mismatch")
        if len(problems) >= 3:
            break
    return f"{PACKAGE_MANIFEST_FILE}: " + "; ".join(problems) if problems else None


def discover_model(model_dir: str | Path | None = None) -> DiscoveryResult:
    """Inspect one model folder. Never raises."""
    root = Path(model_dir) if model_dir is not None else default_model_dir()
    now = datetime.now(timezone.utc)
    base = DiscoveryResult(model_dir=str(root), status="missing", discovered_at=now)
    try:
        if not root.is_dir():
            return replace(base, error="model folder not found")
        manifest_path = root / MANIFEST_FILE
        if not manifest_path.is_file():
            return replace(base, error=f"{MANIFEST_FILE} not found")
        raw = manifest_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        base = replace(base, status="invalid", manifest_hash=digest)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            return replace(base, error=f"{MANIFEST_FILE} is not valid JSON: {exc}")
        try:
            manifest = parse_manifest(data)
        except ValueError as exc:
            return replace(base, error=str(exc)[:1000])
        base = replace(base, manifest=manifest)
        if not (root / manifest.entrypoint).is_file():
            return replace(base, error=f"entrypoint {manifest.entrypoint} not found")
        if manifest.requirements and not (root / manifest.requirements).is_file():
            return replace(base, error=f"requirements file {manifest.requirements} not found")
        verified: bool | None = None
        if (root / PACKAGE_MANIFEST_FILE).is_file():
            problem = verify_package_manifest(root)
            if problem:
                return replace(base, error=problem[:1000], package_verified=False)
            verified = True
        return replace(base, status="valid", package_verified=verified)
    except Exception as exc:  # pragma: no cover - defensive: discovery must never crash startup
        return replace(base, status="invalid", error=f"discovery failed: {type(exc).__name__}: {exc}"[:1000])


# ---------------------------------------------------------------- persistence

def _pg(storage: Any) -> Any | None:
    pg = getattr(storage, "pg", storage)
    if pg is None or getattr(pg, "_is_sqlite", False) or not callable(getattr(pg, "connection", None)):
        return None
    return pg


def record_discovery(storage: Any, result: DiscoveryResult) -> bool:
    """Upsert the result into ``model_registry`` and make it the only active row."""
    pg = _pg(storage)
    if pg is None:
        return False
    manifest_json = result.manifest.model_dump_json() if result.manifest else None
    key = (result.model_dir, result.name, result.version)
    try:
        with pg.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE model_registry SET is_active = FALSE WHERE is_active "
                    "AND NOT (model_dir = %s AND name = %s AND version = %s)", key)
                cur.execute("""
                    INSERT INTO model_registry (
                        model_dir, name, version, contract_version, manifest_hash, status,
                        error, package_verified, manifest_json, is_active, discovered_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, TRUE, %s)
                    ON CONFLICT (model_dir, name, version) DO UPDATE SET
                        contract_version = EXCLUDED.contract_version,
                        manifest_hash = EXCLUDED.manifest_hash,
                        status = EXCLUDED.status, error = EXCLUDED.error,
                        package_verified = EXCLUDED.package_verified,
                        manifest_json = EXCLUDED.manifest_json,
                        is_active = TRUE, discovered_at = EXCLUDED.discovered_at
                """, (*key, result.manifest.contract_version if result.manifest else None,
                      result.manifest_hash, result.status, result.error, result.package_verified,
                      manifest_json, result.discovered_at))
            conn.commit()
        return True
    except Exception as exc:
        logger.warning("Could not record model discovery in model_registry: %s", exc)
        return False


def record_run(storage: Any, status: str, *, at: datetime | None = None) -> bool:
    """Set ``last_run_at`` / ``last_run_status`` on the active model (for the M4 runner)."""
    global _active
    at = at or datetime.now(timezone.utc)
    with _lock:
        if _active is not None:
            _active = replace(_active, last_run_at=at, last_run_status=status[:200])
    pg = _pg(storage)
    if pg is None:
        return False
    try:
        with pg.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE model_registry SET last_run_at = %s, last_run_status = %s "
                            "WHERE is_active", (at, status[:200]))
            conn.commit()
        return True
    except Exception as exc:
        logger.warning("Could not record model run status: %s", exc)
        return False


_COLUMNS = ("model_dir", "name", "version", "contract_version", "manifest_hash", "status", "error",
            "package_verified", "is_active", "discovered_at", "last_run_at", "last_run_status")


def list_registered(storage: Any, limit: int = 50) -> list[dict[str, Any]] | None:
    """Rows from ``model_registry`` (newest first), or None when PostgreSQL is unavailable."""
    pg = _pg(storage)
    if pg is None:
        return None
    try:
        with pg.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {', '.join(_COLUMNS)} FROM model_registry "
                            "ORDER BY is_active DESC, discovered_at DESC LIMIT %s", (limit,))
                rows = cur.fetchall()
    except Exception as exc:
        logger.warning("Could not read model_registry: %s", exc)
        return None
    out = []
    for row in rows:
        item = dict(zip(_COLUMNS, row))
        for key in ("discovered_at", "last_run_at"):
            if isinstance(item[key], datetime):
                item[key] = item[key].isoformat()
        out.append(item)
    return out


# ------------------------------------------------------------- active model

_lock = threading.Lock()
_active: DiscoveryResult | None = None


def refresh_active_model(storage: Any = None, model_dir: str | Path | None = None) -> DiscoveryResult:
    """Discover the model folder, cache it as active, and record it. Never raises."""
    global _active
    result = discover_model(model_dir)
    with _lock:
        previous = _active
        if previous is not None and (previous.model_dir, previous.name, previous.version) == (
                result.model_dir, result.name, result.version):
            result = replace(result, last_run_at=previous.last_run_at,
                             last_run_status=previous.last_run_status)
        _active = result
    if result.status == "valid":
        logger.info("Model %s %s registered from %s", result.name, result.version, result.model_dir)
    else:
        logger.warning("Model folder %s is %s: %s", result.model_dir, result.status, result.error)
    if storage is not None:
        record_discovery(storage, result)
    return result


def get_active_model() -> DiscoveryResult:
    """The last discovery result; discovers once (without recording) if none yet."""
    with _lock:
        current = _active
    return current if current is not None else refresh_active_model()


def get_active_manifest() -> ModelManifest | None:
    """The active model's manifest, or None when it is missing or invalid (for M4/M5)."""
    result = get_active_model()
    return result.manifest if result.status == "valid" else None


def reset_active_model() -> None:
    """Forget the cached discovery (tests)."""
    global _active
    with _lock:
        _active = None


__all__ = [
    "DiscoveryResult", "MODEL_DIR_ENV", "default_model_dir", "discover_model",
    "get_active_manifest", "get_active_model", "list_registered", "record_discovery",
    "record_run", "refresh_active_model", "reset_active_model", "verify_package_manifest",
]
