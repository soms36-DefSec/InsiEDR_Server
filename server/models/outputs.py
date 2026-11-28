"""Validate a model run's output directory against its manifest ``output_schema``.

Pure standard library, streaming CSV reads. M5 reuses this before storing scores.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import date
import json
import math
from pathlib import Path
from typing import Any, Iterable

from server.models.manifest import ModelManifest

_BLANK = ("", "nan", "none", "null")


class ModelOutputError(ValueError):
    """The model's outputs break the contract. The run must not be stored."""


@dataclass(frozen=True)
class OutputValidation:
    """Normalised rows: ``agent_id``, ``date``, ``scores``, ``predicted_class``, ``class_probabilities``."""
    rows: list[dict[str, Any]]
    summary: dict[str, Any]
    files: dict[str, Path] = field(default_factory=dict)


def _bounded(raw: str | None, *, name: str, lo: float, hi: float, optional: bool, line: int) -> float | None:
    if raw is None or raw.strip().lower() in _BLANK:
        if optional:
            return None
        raise ModelOutputError(f"line {line}: {name} is missing")
    try:
        value = float(raw)
    except ValueError:
        raise ModelOutputError(f"line {line}: {name} is not a number") from None
    if not math.isfinite(value) or not lo <= value <= hi:
        raise ModelOutputError(f"line {line}: {name}={value} is outside [{lo}, {hi}]")
    return value


def validate_outputs(manifest: ModelManifest, output_dir: str | Path, *,
                     as_of: date | str | None = None,
                     expected_keys: Iterable[tuple[str, date | str]] | None = None) -> OutputValidation:
    """Raise ``ModelOutputError`` unless ``output_dir`` satisfies the contract.

    ``expected_keys`` (``(agent_id, date)`` pairs that were sent to the model), when given,
    must match the prediction identities exactly: no missing, extra or duplicate rows.
    """
    out = Path(output_dir)
    schema = manifest.output_schema
    names = manifest.outputs.files()
    files = {key: out / rel for key, rel in names.items() if (out / rel).is_file()}
    for required in ("predictions", "summary"):
        if required not in files:
            raise ModelOutputError(f"required output missing: {names[required]}")

    try:
        summary = json.loads(files["summary"].read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ModelOutputError(f"{names['summary']} is not valid JSON: {exc}") from None
    if not isinstance(summary, dict):
        raise ModelOutputError(f"{names['summary']} must be a JSON object")
    as_of_text = as_of.isoformat() if isinstance(as_of, date) else as_of
    if as_of_text is not None and summary.get("as_of") != as_of_text:
        raise ModelOutputError(f"summary.as_of={summary.get('as_of')!r}, expected {as_of_text!r}")
    if "classes" in summary and schema.classes and set(summary["classes"]) != set(schema.classes):
        raise ModelOutputError("summary.classes does not match output_schema.classes")

    agent_col, date_col = schema.identity.agent, schema.identity.date
    prob_cols = ({f"{schema.class_probability_prefix}{c}": c for c in schema.classes}
                 if schema.class_probability_prefix else {})
    required_cols = {agent_col, date_col, *(s.name for s in schema.scores if s.required), *prob_cols}
    if schema.class_field:
        required_cols.add(schema.class_field)
    classes = set(schema.classes)

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    with files["predictions"].open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        header = set(reader.fieldnames or ())
        missing = sorted(required_cols - header)
        if missing:
            raise ModelOutputError(f"{names['predictions']} lacks columns: {', '.join(missing[:10])}")
        for line, raw in enumerate(reader, start=2):
            agent = (raw.get(agent_col) or "").strip()
            day_text = (raw.get(date_col) or "").strip()
            if not agent:
                raise ModelOutputError(f"line {line}: empty {agent_col}")
            try:
                day = date.fromisoformat(day_text)
            except ValueError:
                raise ModelOutputError(f"line {line}: {date_col}={day_text!r} is not YYYY-MM-DD") from None
            key = (agent, day.isoformat())
            if key in seen:
                raise ModelOutputError(f"line {line}: duplicate prediction for {agent} {key[1]}")
            seen.add(key)
            scores = {s.name: _bounded(raw.get(s.name), name=s.name, lo=s.min, hi=s.max,
                                       optional=not s.required, line=line)
                      for s in schema.scores}
            predicted = None
            if schema.class_field:
                predicted = (raw.get(schema.class_field) or "").strip()
                if predicted not in classes:
                    raise ModelOutputError(f"line {line}: unknown class {predicted!r}")
            probabilities = {cls: _bounded(raw.get(col), name=col, lo=0.0, hi=1.0, optional=False, line=line)
                             for col, cls in prob_cols.items()}
            rows.append(dict(agent_id=agent, date=day, scores=scores, predicted_class=predicted,
                             class_probabilities=probabilities or None))

    if expected_keys is not None:
        expected = {(a, d.isoformat() if isinstance(d, date) else str(d)) for a, d in expected_keys}
        if seen != expected:
            extra, absent = len(seen - expected), len(expected - seen)
            raise ModelOutputError(f"prediction identities differ from the input: {extra} unexpected, {absent} missing")
    return OutputValidation(rows=rows, summary=summary, files=files)
