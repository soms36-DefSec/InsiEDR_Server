"""Pydantic model for a model folder's ``model.json`` (contract version 1).

``server/models/model_manifest.schema.json`` is the published JSON Schema for
model authors. This module is the authoritative runtime check and adds the
cross-field rules a JSON Schema cannot express (primary score must exist,
thresholds must name declared scores, and so on). Keep the two in step;
``tests/test_model_registry.py`` checks they agree on the fixtures.
"""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SUPPORTED_CONTRACT_VERSIONS = frozenset({1})
SCHEMA_PATH = Path(__file__).with_name("model_manifest.schema.json")

# Values the server knows how to put in metadata.csv. Model authors pick column
# names; the server fills each column from the named source.
MetadataSource = Literal[
    "agent_id", "hostname", "date", "observation_complete", "source_kind",
    "feature_contract_version", "feature_contract_verified",
    "sensor_coverage_verified", "timezone_verified",
]

_NAME = r"^[A-Za-z0-9][A-Za-z0-9_.+\-]*$"
_COLUMN = r"^[A-Za-z_][A-Za-z0-9_]*$"
ClassName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_]+$", max_length=64)]


def _relative_path(value: str) -> str:
    """Reject absolute paths, drive letters and parent traversal."""
    if not value or "\\" in value or ":" in value:
        raise ValueError(f"must be a relative POSIX path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"must stay inside the model folder: {value!r}")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FeatureSpec(_Strict):
    name: str = Field(pattern=_COLUMN)
    type: Literal["number", "integer", "binary"] = "number"
    unit: str = Field(min_length=1, max_length=64)
    required: bool = True
    min: float | None = None
    max: float | None = None
    description: str | None = None

    @model_validator(mode="after")
    def _range(self) -> "FeatureSpec":
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError(f"feature {self.name}: min > max")
        return self


class MetadataColumn(_Strict):
    name: str = Field(pattern=_COLUMN)
    source: MetadataSource


class FeatureConstraint(_Strict):
    """``left <= right`` for every row (for example a subset count <= its total)."""
    type: Literal["lte"]
    left: str
    right: str


def _default_metadata() -> tuple[MetadataColumn, ...]:
    return (MetadataColumn(name="agent_id", source="agent_id"),
            MetadataColumn(name="date", source="date"))


class InputSchema(_Strict):
    feature_contract_version: str | None = None
    features: tuple[FeatureSpec, ...] = Field(min_length=1)
    metadata_columns: tuple[MetadataColumn, ...] = Field(default_factory=_default_metadata)
    constraints: tuple[FeatureConstraint, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> "InputSchema":
        names = [f.name for f in self.features]
        if len(names) != len(set(names)):
            raise ValueError("input_schema.features has duplicate names")
        meta = [m.name for m in self.metadata_columns]
        if len(meta) != len(set(meta)):
            raise ValueError("input_schema.metadata_columns has duplicate names")
        sources = [m.source for m in self.metadata_columns]
        for needed in ("agent_id", "date"):
            if sources.count(needed) != 1:
                raise ValueError(f"input_schema.metadata_columns needs exactly one column with source '{needed}'")
        known = set(names)
        for c in self.constraints:
            if c.left not in known or c.right not in known:
                raise ValueError(f"constraint {c.left} <= {c.right} names an undeclared feature")
        return self

    @property
    def feature_names(self) -> tuple[str, ...]:
        return tuple(f.name for f in self.features)

    def column_for(self, source: str) -> str:
        return next(m.name for m in self.metadata_columns if m.source == source)


class ScoreField(_Strict):
    name: str = Field(pattern=_COLUMN)
    min: float = 0.0
    max: float = 1.0
    required: bool = True
    description: str | None = None

    @model_validator(mode="after")
    def _range(self) -> "ScoreField":
        if self.min >= self.max:
            raise ValueError(f"score {self.name}: min must be < max")
        return self


class Identity(_Strict):
    agent: str = Field(default="agent_id", pattern=_COLUMN)
    date: str = Field(default="date", pattern=_COLUMN)


class OutputSchema(_Strict):
    identity: Identity = Field(default_factory=Identity)
    scores: tuple[ScoreField, ...] = Field(min_length=1)
    primary_score: str
    classes: tuple[ClassName, ...] = ()
    class_field: str | None = Field(default=None, pattern=_COLUMN)
    class_probability_prefix: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    anomaly_thresholds: dict[str, float] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _consistent(self) -> "OutputSchema":
        names = [s.name for s in self.scores]
        if len(names) != len(set(names)):
            raise ValueError("output_schema.scores has duplicate names")
        by_name = {s.name: s for s in self.scores}
        primary = by_name.get(self.primary_score)
        if primary is None:
            raise ValueError(f"primary_score {self.primary_score!r} is not a declared score")
        if not primary.required:
            raise ValueError("primary_score must be a required score")
        if len(self.classes) != len(set(self.classes)):
            raise ValueError("output_schema.classes has duplicates")
        if (self.class_field or self.class_probability_prefix) and not self.classes:
            raise ValueError("class_field / class_probability_prefix need a non-empty classes list")
        for name, value in self.anomaly_thresholds.items():
            spec = by_name.get(name)
            if spec is None:
                raise ValueError(f"anomaly_thresholds names undeclared score {name!r}")
            if not spec.min <= value <= spec.max:
                raise ValueError(f"anomaly threshold for {name} is outside its range")
        columns = set(names) | {self.identity.agent, self.identity.date}
        if self.class_field:
            columns.add(self.class_field)
        if len(columns) != len(names) + 2 + (1 if self.class_field else 0):
            raise ValueError("identity, score and class columns must have distinct names")
        return self

    def score(self, name: str) -> ScoreField:
        return next(s for s in self.scores if s.name == name)


class Outputs(_Strict):
    """File names inside the output directory. Extra keys name optional files."""
    model_config = ConfigDict(extra="allow", frozen=True)
    predictions: str = "predictions.csv"
    summary: str = "summary.json"

    @model_validator(mode="after")
    def _paths(self) -> "Outputs":
        for key, value in self.files().items():
            if not isinstance(value, str):
                raise ValueError(f"outputs.{key} must be a file name")
            _relative_path(value)
        return self

    def files(self) -> dict[str, str]:
        return {"predictions": self.predictions, "summary": self.summary, **(self.model_extra or {})}


class ScoreScaling(_Strict):
    method: Literal["linear"] = "linear"
    input_min: float = 0.0
    input_max: float = 1.0

    @model_validator(mode="after")
    def _range(self) -> "ScoreScaling":
        if self.input_min >= self.input_max:
            raise ValueError("score_scaling.input_min must be < input_max")
        return self

    def to_0_100(self, value: float) -> float:
        scaled = (value - self.input_min) / (self.input_max - self.input_min) * 100.0
        return min(100.0, max(0.0, scaled))


class DetectorSpec(_Strict):
    detector_name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    confidence: float = Field(ge=0.0, le=1.0)
    score_scaling: ScoreScaling = Field(default_factory=ScoreScaling)
    reason_template: str | None = Field(default=None, max_length=200)


class ModelManifest(_Strict):
    name: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=64, pattern=_NAME)
    contract_version: int
    description: str | None = Field(default=None, max_length=2000)
    entrypoint: str
    cadence: Literal["daily", "per_batch"]
    python: str | None = Field(default=None, max_length=32)
    requirements: str | None = None
    venv: str | None = None
    max_runtime_seconds: int = Field(ge=1, le=6 * 3600)
    min_history_days: int = Field(default=0, ge=0, le=366)
    max_reviews: int = Field(default=20, ge=1, le=1000)
    input_schema: InputSchema
    output_schema: OutputSchema
    outputs: Outputs = Field(default_factory=Outputs)
    detector: DetectorSpec

    @field_validator("contract_version")
    @classmethod
    def _contract(cls, value: int) -> int:
        if value not in SUPPORTED_CONTRACT_VERSIONS:
            raise ValueError(f"unsupported contract_version {value}; this server supports "
                             f"{sorted(SUPPORTED_CONTRACT_VERSIONS)}")
        return value

    @field_validator("entrypoint", "requirements", "venv")
    @classmethod
    def _paths(cls, value: str | None) -> str | None:
        return None if value is None else _relative_path(value)

    @field_validator("entrypoint")
    @classmethod
    def _python_entrypoint(cls, value: str) -> str:
        if not value.endswith(".py"):
            raise ValueError("entrypoint must be a .py file run by the model's interpreter")
        return value


_MANIFEST_SCHEMA: dict | None = None


def _json_schema() -> dict | None:
    global _MANIFEST_SCHEMA
    if _MANIFEST_SCHEMA is None:
        try:
            _MANIFEST_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    return _MANIFEST_SCHEMA


def _schema_errors(data: object) -> list[str]:
    """Check against the published JSON Schema when ``jsonschema`` is installed.

    ``jsonschema`` is optional (it is not in the API image); pydantic runs either way.
    """
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return []
    schema = _json_schema()
    if schema is None:
        return []
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
            for e in sorted(validator.iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))][:5]


def parse_manifest(data: object) -> ModelManifest:
    """Validate a decoded ``model.json``. Raises ``ValueError`` with a short reason."""
    errors = _schema_errors(data)
    if errors:
        raise ValueError("model.json does not match the schema: " + "; ".join(errors))
    try:
        return ModelManifest.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError -> short, log-safe text
        errors = getattr(exc, "errors", None)
        if callable(errors):
            parts = [f"{'.'.join(map(str, e.get('loc', ()))) or '<root>'}: {e.get('msg')}"
                     for e in errors()[:5]]
            raise ValueError("model.json is invalid: " + "; ".join(parts)) from None
        raise ValueError(f"model.json is invalid: {exc}") from None


def load_manifest(path: str | Path) -> ModelManifest:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"model.json is not valid JSON: line {exc.lineno} column {exc.colno}: {exc.msg}") from None
    return parse_manifest(data)

