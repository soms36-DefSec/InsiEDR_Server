"""Phase M (M1/M2/M7): model package contract, registry and stub-model contract tests."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from server.models.manifest import SCHEMA_PATH, load_manifest, parse_manifest
from server.models.outputs import ModelOutputError, validate_outputs
from server.models import registry
from tests.route_helpers import all_routes
from server.models.registry import (
    discover_model, get_active_manifest, record_discovery, refresh_active_model,
)

ROOT = Path(__file__).resolve().parents[1]
STUB = ROOT / "tests" / "fixtures" / "stub_model"
V3 = ROOT / "model"
AS_OF = "2026-11-27"


@pytest.fixture(autouse=True)
def _fresh_registry():
    registry.reset_active_model()
    yield
    registry.reset_active_model()


@pytest.fixture
def stub_copy(tmp_path):
    target = tmp_path / "stub_model"
    shutil.copytree(STUB, target)
    return target


def _write_package_manifest(folder: Path, files: list[str]) -> None:
    entries = []
    for rel in files:
        data = (folder / rel).read_bytes()
        entries.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    (folder / "PACKAGE_MANIFEST.json").write_text(json.dumps({"model": "stub", "files": entries}),
                                                  encoding="utf-8")


# ------------------------------------------------------------------ M1 manifests

def test_stub_is_discovered_as_valid():
    result = discover_model(STUB)
    assert result.status == "valid", result.error
    assert result.manifest.name == "Stub Model"
    assert result.package_verified is None  # no PACKAGE_MANIFEST.json in the fixture
    assert result.manifest_hash == hashlib.sha256((STUB / "model.json").read_bytes()).hexdigest()


def test_model_v3_manifest_validates_and_matches_server_constants():
    from server.risk.daily_adapter import CONTRACT_VERSION, FALLBACK_CLASSES, RAW_FEATURES

    manifest = load_manifest(V3 / "model.json")
    assert manifest.contract_version == 1
    assert manifest.input_schema.feature_names == tuple(RAW_FEATURES)
    assert manifest.input_schema.feature_contract_version == CONTRACT_VERSION
    assert manifest.output_schema.classes == tuple(FALLBACK_CLASSES)
    assert manifest.output_schema.identity.agent == "hostname"
    assert manifest.output_schema.anomaly_thresholds == {
        "threat_probability": 0.5247461037635804, "drift_error": 0.37640477627357144}
    assert manifest.detector.detector_name == "ml_pipeline"
    assert manifest.detector.confidence == 0.85
    assert manifest.min_history_days == 22
    # ml_worker.py reads these V3 file names; the outputs map must express them.
    assert manifest.outputs.files()["predictions"] == "daily_predictions.csv"
    assert {"rankings", "review_queue"} <= set(manifest.outputs.files())


def test_model_v3_folder_is_valid_and_package_hashes_verify():
    result = discover_model(V3)
    assert result.status == "valid", result.error
    assert result.package_verified is True


def test_json_schema_agrees_with_pydantic_on_fixtures():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    for path in (STUB / "model.json", V3 / "model.json"):
        jsonschema.validate(json.loads(path.read_text(encoding="utf-8")), schema)
    bad = json.loads((STUB / "model.json").read_text(encoding="utf-8"))
    bad["cadence"] = "hourly"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema)


@pytest.mark.parametrize("mutate, reason", [
    (lambda m: m.pop("entrypoint"), "entrypoint"),
    (lambda m: m.update(contract_version=2), "contract_version"),
    (lambda m: m.update(entrypoint="../evil.py"), "entrypoint"),
    (lambda m: m["output_schema"].update(primary_score="nope"), "primary_score"),
    (lambda m: m["output_schema"].update(anomaly_thresholds={"risk": 7}), "risk"),
    (lambda m: m["input_schema"].update(metadata_columns=[{"name": "date", "source": "date"}]), "agent_id"),
])
@pytest.mark.parametrize("with_jsonschema", [True, False], ids=["jsonschema", "pydantic-only"])
def test_bad_manifest_fields_are_rejected(monkeypatch, mutate, reason, with_jsonschema):
    if not with_jsonschema:  # the API image has no jsonschema; pydantic alone must still reject
        from server.models import manifest as manifest_module
        monkeypatch.setattr(manifest_module, "_schema_errors", lambda _data: [])
    data = json.loads((STUB / "model.json").read_text(encoding="utf-8"))
    mutate(data)
    with pytest.raises(ValueError) as exc:
        parse_manifest(data)
    assert reason in str(exc.value)


# ------------------------------------------------------------------ M2 discovery

def test_malformed_manifest_is_invalid_with_reason(stub_copy):
    (stub_copy / "model.json").write_text("{ not json", encoding="utf-8")
    result = discover_model(stub_copy)
    assert result.status == "invalid"
    assert "not valid JSON" in result.error
    assert result.manifest is None


def test_schema_violation_is_invalid_with_reason(stub_copy):
    data = json.loads((stub_copy / "model.json").read_text(encoding="utf-8"))
    data["cadence"] = "hourly"
    (stub_copy / "model.json").write_text(json.dumps(data), encoding="utf-8")
    result = discover_model(stub_copy)
    assert result.status == "invalid"
    assert "cadence" in result.error


def test_missing_entrypoint_is_invalid(stub_copy):
    (stub_copy / "predict.py").unlink()
    result = discover_model(stub_copy)
    assert result.status == "invalid"
    assert "entrypoint" in result.error


def test_missing_folder_and_missing_manifest(tmp_path):
    assert discover_model(tmp_path / "nope").status == "missing"
    empty = tmp_path / "empty"
    empty.mkdir()
    result = discover_model(empty)
    assert result.status == "missing"
    assert "model.json" in result.error


def test_package_manifest_verified_and_hash_mismatch(stub_copy):
    _write_package_manifest(stub_copy, ["predict.py"])
    assert discover_model(stub_copy).package_verified is True
    with (stub_copy / "predict.py").open("a", encoding="utf-8") as fh:
        fh.write("# tampered\n")
    result = discover_model(stub_copy)
    assert result.status == "invalid"
    assert result.package_verified is False
    assert "predict.py" in result.error and "mismatch" in result.error


def test_package_manifest_rejects_unsafe_paths(stub_copy):
    (stub_copy / "PACKAGE_MANIFEST.json").write_text(
        json.dumps({"files": [{"path": "../outside.txt", "sha256": "0" * 64}]}), encoding="utf-8")
    result = discover_model(stub_copy)
    assert result.status == "invalid"
    assert "unsafe path" in result.error


def test_refresh_uses_env_and_get_active_manifest(monkeypatch, tmp_path):
    monkeypatch.setenv("INSIEDR_MODEL_DIR", str(STUB))
    assert refresh_active_model().status == "valid"
    assert get_active_manifest().name == "Stub Model"
    monkeypatch.setenv("INSIEDR_MODEL_DIR", str(tmp_path / "gone"))
    assert refresh_active_model().status == "missing"
    assert get_active_manifest() is None


class _Cursor:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=()):
        assert query.count("%s") == len(params)
        self.log.append((" ".join(query.split()), params))


class _Conn(_Cursor):
    def cursor(self):
        return _Cursor(self.log)

    def commit(self):
        self.log.append(("COMMIT", ()))


class _PG:
    _is_sqlite = False

    def __init__(self):
        self.log = []

    def connection(self):
        return _Conn(self.log)


def test_record_discovery_upserts_single_active_row():
    pg = _PG()
    assert record_discovery(pg, discover_model(STUB)) is True
    statements = [q for q, _ in pg.log]
    assert statements[0].startswith("UPDATE model_registry SET is_active = FALSE")
    assert statements[1].startswith("INSERT INTO model_registry")
    insert_params = pg.log[1][1]
    assert insert_params[1:3] == ("Stub Model", "0.1.0") and insert_params[5] == "valid"
    assert statements[-1] == "COMMIT"


def test_record_discovery_skips_sqlite_and_survives_db_errors():
    class _Sqlite(_PG):
        _is_sqlite = True

    class _Broken(_PG):
        def connection(self):
            raise RuntimeError("db down")

    assert record_discovery(_Sqlite(), discover_model(STUB)) is False
    assert record_discovery(_Broken(), discover_model(STUB)) is False


def test_migration_is_postgres_only_and_declares_registry_columns():
    sql = (ROOT / "server/storage/migrations/022_model_registry_pg.sql").read_text(encoding="utf-8")
    for column in ("name", "version", "contract_version", "manifest_hash", "status", "error",
                   "discovered_at", "last_run_at", "last_run_status"):
        assert f"\n    {column} " in sql
    assert "'valid', 'invalid', 'missing'" in sql


# ------------------------------------------------------------------------ API

def _api_client(monkeypatch) -> TestClient:
    from server.api.v1.models import router

    monkeypatch.setenv("INSIEDR_OPERATOR_ROLES", "viewer-models:soc_viewer@tenant-alpha")
    app = FastAPI()
    app.state.storage = None
    app.include_router(router)
    return TestClient(app)


def test_active_model_api_returns_stub_metadata(monkeypatch):
    monkeypatch.setenv("INSIEDR_MODEL_DIR", str(STUB))
    refresh_active_model()
    client = _api_client(monkeypatch)
    headers = {"X-Operator-Key": "viewer-models"}
    body = client.get("/api/v1/models/active", headers=headers).json()
    model = body["model"]
    assert model["status"] == "valid"
    assert (model["name"], model["version"], model["contract_version"]) == ("Stub Model", "0.1.0", 1)
    assert model["classes"] == ["BENIGN", "SUSPICIOUS"]
    assert model["primary_score"] == "risk"
    assert model["detector"]["detector_name"] == "stub_model"
    listing = client.get("/api/v1/models", headers=headers).json()
    assert listing["count"] == 1 and listing["models"][0]["name"] == "Stub Model"


def test_active_model_api_reports_invalid_model_without_error(monkeypatch, stub_copy):
    (stub_copy / "model.json").write_text("[]", encoding="utf-8")
    monkeypatch.setenv("INSIEDR_MODEL_DIR", str(stub_copy))
    refresh_active_model()
    client = _api_client(monkeypatch)
    response = client.get("/api/v1/models/active", headers={"X-Operator-Key": "viewer-models"})
    assert response.status_code == 200
    assert response.json()["model"]["status"] == "invalid"
    assert response.json()["model"]["error"]


def test_app_registers_models_router_and_starts_with_broken_model(monkeypatch, stub_copy):
    from server.app import create_app

    (stub_copy / "model.json").write_text("{ broken", encoding="utf-8")
    monkeypatch.setenv("INSIEDR_MODEL_DIR", str(stub_copy))
    monkeypatch.delenv("INSIEDR_DATABASE_DSN", raising=False)
    monkeypatch.delenv("DATABASE_DSN", raising=False)
    app = create_app(storage=None, apply_migrations=False)
    paths = {getattr(route, "path", None) for route in all_routes(app)}
    assert {"/api/v1/models", "/api/v1/models/active"} <= paths
    with TestClient(app):  # lifespan runs discovery; it must not raise
        pass
    assert registry.get_active_model().status == "invalid"


# ------------------------------------------------------------- M7 stub run

def _write_inputs(manifest, rows, folder: Path) -> tuple[Path, Path]:
    """What the server's feature export (M3/M4) does: columns come only from the manifest."""
    features = folder / "X.csv"
    metadata = folder / "metadata.csv"
    names = manifest.input_schema.feature_names
    with features.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(names)
        for row in rows:
            writer.writerow([row["features"][n] for n in names])
    with metadata.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([c.name for c in manifest.input_schema.metadata_columns])
        for row in rows:
            writer.writerow([row[c.source] for c in manifest.input_schema.metadata_columns])
    return features, metadata


def _run_stub(tmp_path):
    manifest = load_manifest(STUB / "model.json")
    rows = [
        {"agent_id": "agent-a", "date": "2026-11-26", "features": {"event_count": 120, "failed_logons": 0}},
        {"agent_id": "agent-a", "date": AS_OF, "features": {"event_count": 900, "failed_logons": 7}},
        {"agent_id": "agent-b", "date": AS_OF, "features": {"event_count": 15, "failed_logons": 1}},
    ]
    features, metadata = _write_inputs(manifest, rows, tmp_path)
    out = tmp_path / "out"
    result = subprocess.run(
        [sys.executable, str(STUB / manifest.entrypoint), "--features", str(features),
         "--metadata", str(metadata), "--output", str(out), "--as-of", AS_OF,
         "--max-reviews", str(manifest.max_reviews)],
        cwd=tmp_path, capture_output=True, text=True, timeout=manifest.max_runtime_seconds, check=False)
    assert result.returncode == 0, result.stderr
    return manifest, rows, out


def test_stub_entrypoint_outputs_validate_against_output_schema(tmp_path):
    manifest, rows, out = _run_stub(tmp_path)
    validated = validate_outputs(manifest, out, as_of=AS_OF,
                                 expected_keys=[(r["agent_id"], r["date"]) for r in rows])
    assert len(validated.rows) == 3
    by_key = {(r["agent_id"], r["date"].isoformat()): r for r in validated.rows}
    hot = by_key[("agent-a", AS_OF)]
    assert hot["predicted_class"] == "SUSPICIOUS"
    assert hot["scores"]["risk"] >= manifest.output_schema.anomaly_thresholds["risk"]
    assert manifest.detector.score_scaling.to_0_100(hot["scores"]["risk"]) == pytest.approx(
        hot["scores"]["risk"] * 100)
    assert set(hot["class_probabilities"]) == {"BENIGN", "SUSPICIOUS"}
    assert validated.summary["as_of"] == AS_OF


def _rewrite_predictions(out: Path, edit) -> None:
    path = out / "predictions.csv"
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        fields, rows = reader.fieldnames, list(reader)
    edit(rows)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


@pytest.mark.parametrize("edit, message", [
    (lambda rows: rows[0].update(risk="1.5"), "outside"),
    (lambda rows: rows[0].update(risk=""), "missing"),
    (lambda rows: rows[0].update(predicted_class="EVIL"), "unknown class"),
    (lambda rows: rows[0].update(date="27/11/2026"), "YYYY-MM-DD"),
    (lambda rows: rows.append(dict(rows[0])), "duplicate"),
])
def test_validate_outputs_rejects_contract_breaks(tmp_path, edit, message):
    manifest, _rows, out = _run_stub(tmp_path)
    _rewrite_predictions(out, edit)
    with pytest.raises(ModelOutputError, match=message):
        validate_outputs(manifest, out, as_of=AS_OF)


def test_validate_outputs_checks_summary_and_identities(tmp_path):
    manifest, rows, out = _run_stub(tmp_path)
    with pytest.raises(ModelOutputError, match="as_of"):
        validate_outputs(manifest, out, as_of="2026-11-01")
    with pytest.raises(ModelOutputError, match="identities"):
        validate_outputs(manifest, out, expected_keys=[(r["agent_id"], r["date"]) for r in rows[:2]])
    (out / "summary.json").unlink()
    with pytest.raises(ModelOutputError, match="summary.json"):
        validate_outputs(manifest, out)
