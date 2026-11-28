# Model integration contract (contract version 1)

This document defines what a model folder must contain so the InsiEDR server can find it, feed it
telemetry, run it, check its outputs, store them and show them on the dashboard **without server
code changes**. It is Phase M step M1 in `docs/SERVER_AUDIT_2026-11-28.md`.

The server **never imports model code**. It talks to a model only through:

1. `model.json`, a manifest the server reads and validates;
2. two CSV input files it writes;
3. a subprocess call to the model's entrypoint;
4. files the model writes into an output directory.

Machine-readable pieces:

| Piece | Location |
|---|---|
| JSON Schema for `model.json` | `server/models/model_manifest.schema.json` |
| Runtime validation (pydantic, plus cross-field rules) | `server/models/manifest.py` |
| Discovery, hash checks and the registry table | `server/models/registry.py`, migration `022_model_registry_pg.sql` |
| Output validation | `server/models/outputs.py` (`validate_outputs()`) |
| Reference stub model | `tests/fixtures/stub_model/` |
| Model V3 manifest | `model/model.json` |

## 1. Folder layout

```
<model folder>/            # INSIEDR_MODEL_DIR (default <repo>/model, /app/model in Docker)
  model.json               # required: the manifest (section 2)
  <entrypoint>.py          # required: the CLI (section 3)
  requirements.txt         # optional: named by "requirements"
  PACKAGE_MANIFEST.json    # optional: per-file sha256 (section 5)
  ...                      # anything else the model needs (weights, code, docs)
```

Only one model folder is active at a time: the one `INSIEDR_MODEL_DIR` points to. To switch models,
point the variable at another folder (or replace the folder) and restart the server.

## 2. `model.json`

All paths are relative POSIX paths inside the model folder (no `/` prefix, no `..`, no `\`, no drive letters).

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Display name, for example `"Model V3"`. |
| `version` | yes | Version string. Starts with a letter or digit; may contain `. _ - +`. |
| `contract_version` | yes | Must be `1` for this document. The server refuses versions it does not know. |
| `description` | no | Free text for the dashboard. |
| `entrypoint` | yes | The `.py` file the server runs (section 3). Must exist. |
| `cadence` | yes | `daily` (one row per agent per UTC day, run nightly) or `per_batch` (rows built from a telemetry batch). |
| `python` | no | Python version the model was built for, for example `"3.12"`. Informational. |
| `requirements` | no | Path to the pip requirements file. Must exist when set. Used to build the isolated model environment (M4). |
| `venv` | no | Path to a prebuilt virtual environment inside the folder, for example `.venv`. |
| `max_runtime_seconds` | yes | Hard timeout for one run (1 to 21600). The run is killed and marked failed after it. |
| `min_history_days` | no (0) | Consecutive complete days an agent needs before its scores feed risk. |
| `max_reviews` | no (20) | Default for `--max-reviews` (review-queue budget). |
| `input_schema` | yes | Section 2.1. |
| `output_schema` | yes | Section 2.2. |
| `outputs` | no | Section 2.3. Defaults to `predictions.csv` and `summary.json`. |
| `detector` | yes | Section 2.4. |

Unknown top-level fields are rejected, so typos fail loudly.

### 2.1 `input_schema`

```json
"input_schema": {
  "feature_contract_version": "v3_daily40_observed_v1",
  "features": [
    {"name": "successful_logons", "type": "number", "unit": "count_per_day", "required": true, "min": 0},
    {"name": "after_hours_logon_ratio", "type": "number", "unit": "ratio", "min": 0, "max": 1}
  ],
  "metadata_columns": [
    {"name": "hostname", "source": "agent_id"},
    {"name": "date", "source": "date"}
  ],
  "constraints": [{"type": "lte", "left": "unique_pc_count", "right": "successful_logons"}]
}
```

- `features` is **ordered**. The server writes `X.csv` with exactly these columns in exactly this order.
  - `type`: `number`, `integer` or `binary` (0/1).
  - `unit`: free text, for example `count_per_day`, `seconds`, `bytes`, `ratio`, `entropy`, `flag`.
  - `required` (default `true`): a row with a missing required feature is **not sent** to the model.
    The server records it as abstained. **Missing values are never written as zero.**
  - `min` / `max`: optional bounds the feature producer (M3) enforces.
- `feature_contract_version`: the version string the server's feature producer must stamp on rows it
  builds for this model. Rows with another version are not sent.
- `metadata_columns`: the columns of `metadata.csv`, in order. The model picks the column **name**;
  the server fills it from the named **source**. Sources the server knows:

  | Source | Value |
  |---|---|
  | `agent_id` | Stable endpoint id (the server's identity key). Required, exactly once. |
  | `date` | UTC day, `YYYY-MM-DD`. Required, exactly once. |
  | `hostname` | Display hostname (can change; never use it as a key). |
  | `observation_complete` | `1` when sensor coverage for the day was verified. |
  | `source_kind` | `observed_unlabeled` or `observed_labeled`. |
  | `feature_contract_version` | The version string above. |
  | `feature_contract_verified`, `sensor_coverage_verified`, `timezone_verified` | `1` when the server's producer verified them. |

  Default when omitted: `[{"name": "agent_id", "source": "agent_id"}, {"name": "date", "source": "date"}]`.
- `constraints`: optional row rules (`lte`: `left <= right`) that the producer checks before export.

### 2.2 `output_schema`

```json
"output_schema": {
  "identity": {"agent": "hostname", "date": "date"},
  "scores": [
    {"name": "threat_probability", "min": 0, "max": 1, "required": true},
    {"name": "drift_error", "min": 0, "max": 1, "required": false}
  ],
  "primary_score": "threat_probability",
  "classes": ["BENIGN", "CREDENTIAL_DUMP"],
  "class_field": "predicted_scenario",
  "class_probability_prefix": "prob_",
  "anomaly_thresholds": {"threat_probability": 0.52, "drift_error": 0.38}
}
```

- `identity`: the column names in `predictions.csv` holding the agent id and the date.
  Defaults: `agent_id` and `date`. The agent column must contain the value the server sent in the
  `agent_id`-sourced metadata column.
- `scores`: numeric columns with their allowed range. A `required` score must be present and in range on
  every row. An optional score may be blank (or `nan`) but must be in range when present.
- `primary_score`: the threat score the risk engine uses. It must be a declared, required score.
- `classes`: the class labels. Letters, digits and `_` only.
- `class_field` (optional): the column holding the predicted class. Its value must be one of `classes`.
- `class_probability_prefix` (optional): when set, `predictions.csv` must have one column
  `<prefix><class>` per class, each in `[0, 1]`.
- `anomaly_thresholds`: score name → threshold. A row is an anomaly when **any** listed score is at or
  above its threshold. Thresholds must lie inside the score's range.

### 2.3 `outputs`

Maps logical names to file names inside the output directory:

```json
"outputs": {"predictions": "predictions.csv", "summary": "summary.json", "review_queue": "review_queue.csv"}
```

`predictions` and `summary` are required files (defaults `predictions.csv`, `summary.json`). Any other key
names an optional extra file. The server ignores extra files it has no use for. This map lets an
existing model keep its own file names (Model V3 writes `daily_predictions.csv`).

### 2.4 `detector`

How the model's primary score enters the risk engine (used by M5):

```json
"detector": {
  "detector_name": "ml_pipeline",
  "confidence": 0.85,
  "score_scaling": {"method": "linear", "input_min": 0, "input_max": 1},
  "reason_template": "Model V3 host hypothesis: {predicted_scenario}"
}
```

- `detector_name`: lower-case identifier shown in `correlated_signals_json`.
- `confidence`: 0–1 weight passed to the aggregator.
- `score_scaling`: the primary score is mapped linearly from `[input_min, input_max]` to 0–100 and clamped.
- `reason_template`: optional; `{column}` placeholders are filled from the prediction row.

Whether a model's scores change live risk (active) or are only stored and shown (shadow) is an operator
decision, not part of the manifest. It is handled in M5.

## 3. CLI contract

The server runs, with the model's own interpreter, working directory set to the model folder:

```
<python> <entrypoint> --features X.csv --metadata metadata.csv --output DIR --as-of YYYY-MM-DD --max-reviews N
```

| Argument | Meaning |
|---|---|
| `--features` | CSV with a header, columns exactly `input_schema.features` in order, one row per (agent, day). |
| `--metadata` | CSV with a header, columns exactly `input_schema.metadata_columns`, same row count and order as `X.csv`. |
| `--output` | Directory to write into. It may not exist yet; the model creates it. |
| `--as-of` | The UTC review day. Rows dated after it are never sent. |
| `--max-reviews` | Review-queue budget (`max_reviews` from the manifest unless the operator overrides it). Models without a review queue accept and ignore it. |

Rules:

- Exit code `0` means success. Any other code fails the run; the server keeps the last ~1000 characters
  of stderr as the error and stores nothing from that run.
- The run is killed after `max_runtime_seconds`.
- The server sets `OMP_NUM_THREADS`, `MKL_NUM_THREADS` and `OPENBLAS_NUM_THREADS` (2 today) and runs the
  model in a separate process (and, from M4, a separate container), never inside the API process.
- The model must not need network access and must not write outside `--output` (and its own temp files).
- Inputs contain no labels. Rows that failed admission (missing sensors, wrong contract version) are not sent.
- Stdout is ignored. Write results to files.

### Outputs

`DIR/<outputs.predictions>`: CSV, one row per input (agent, day), with the identity columns, every required
score, the class field and class probability columns when declared. Extra columns are allowed and ignored.
Exactly the input identities must come back: no missing, extra or duplicate rows.

`DIR/<outputs.summary>`: a JSON object. Required key: `as_of`, equal to `--as-of`. If it has `classes`, it
must equal `output_schema.classes`. Recommended keys: `model_name`, `rows`, `reviewed`.

`validate_outputs(manifest, DIR, as_of=..., expected_keys=...)` in `server/models/outputs.py` applies all of
these rules. A run that fails it is recorded as failed and nothing is stored.

## 4. Discovery and status

At startup (and when `refresh_active_model()` is called) the server:

1. resolves `INSIEDR_MODEL_DIR`;
2. reads and validates `model.json` (JSON Schema when `jsonschema` is installed, then pydantic and the
   cross-field rules);
3. checks that the entrypoint and requirements file exist;
4. verifies `PACKAGE_MANIFEST.json` when present;
5. records the result in the `model_registry` table and caches it in memory.

| Status | Meaning |
|---|---|
| `valid` | Everything above passed. |
| `invalid` | `model.json` is malformed or breaks the contract, a referenced file is missing, or a hash does not match. `error` says why. |
| `missing` | The folder or its `model.json` does not exist. |

A missing or invalid model is logged as a warning and never stops the server. `GET /api/v1/models/active`
returns the status, error and manifest summary; `GET /api/v1/models` lists registry rows.

## 5. `PACKAGE_MANIFEST.json` (optional)

```json
{
  "model": "Model V3",
  "files": [
    {"path": "predict.py", "sha256": "<64 hex>", "bytes": 4810},
    {"path": "run/pipeline.joblib", "sha256": "<64 hex>", "bytes": 20123456}
  ]
}
```

When present, every listed file must exist, match `bytes` (when given) and match `sha256`; otherwise the
model is `invalid`. Paths follow the same relative-path rules as `model.json`. Files that are not listed are
allowed, so `model.json` can be added after packaging without regenerating the hashes. Generate hashes on
a checkout with LF line endings (the Model V3 folder has `.gitattributes` with `eol=lf` for this reason).

## 6. Writing a new model

1. Copy `tests/fixtures/stub_model/` as a starting point.
2. List your features in `input_schema.features` in the order your code expects, with units.
3. Declare your score columns, classes and thresholds in `output_schema`, and file names in `outputs`.
4. Make the entrypoint accept the CLI above and write the outputs.
5. Check it locally: `python -c "from server.models.registry import discover_model; print(discover_model('path/to/folder'))"`.
6. Point `INSIEDR_MODEL_DIR` at the folder and restart. Check `GET /api/v1/models/active`.

## 7. How Model V3 conforms (`model/model.json`)

Model V3 is described as-is; no file in `model/` was changed apart from adding `model.json`.

| Contract item | Model V3 |
|---|---|
| Entrypoint | `predict.py` (already takes `--features --metadata --output --as-of --max-reviews`). |
| Features | The 40 `raw_features` from `model/run/schema.json`, in that order. |
| Metadata | Column `hostname` is filled from `agent_id` (V3 groups history by this column, so it must be the stable id), plus `date`, `observation_complete`, `source_kind`, `feature_contract_version`, `feature_contract_verified`, `sensor_coverage_verified`, `timezone_verified`. |
| Output identity | `hostname` / `date`. |
| Predictions file | `daily_predictions.csv` via `outputs.predictions`. |
| Extra outputs | `host_rankings.csv` (`rankings`), `review_queue.csv` (`review_queue`), `feature_shift_monitor.csv`. |
| Scores | `threat_probability` (primary), `if_risk`, `fused_risk` (required); `forecasted_risk`, `drift_error` (blank during warmup). |
| Classes | The eight scenarios, `predicted_scenario` + `prob_<class>`. |
| Thresholds | `threat_probability` ≥ 0.5247461037635804 or `drift_error` ≥ 0.37640477627357144. |
| Detector | `ml_pipeline`, confidence 0.85, score × 100. |
| History | `min_history_days` 22 (15 review days + 7-day warmup). |

Parts of Model V3 that the generic contract does not cover, and which stay V3-specific in
`server/risk/ml_worker.py` until M4/M5:

- `pair_threat` lives in `host_rankings.csv` (one row per host, not per host-day), and the current risk cache
  requires it. The contract only validates per-row scores in the predictions file.
- `review_queue.csv` has its own columns (`review_route`, `evidence_dates`, `pair_threat`) and cross-checks
  against `host_rankings.csv`. The contract treats both as optional extras.
- The worker also checks `summary.source_admission == "observed_contract_attested_not_independently_validated"`,
  which is a V3 attestation, not a contract rule.
- V3 marks temporal warmup by leaving `drift_error` blank; the worker maps that to `selection_status = temporal_warmup`.
- V3 writes `behavior_probability_*`, `behavior_label_*` and `behavior_status_*` columns; they are allowed
  as extra columns but not declared.
- The Docker image copies only `model/run/schema.json`, so inside the container V3 is reported as
  `missing` until M4 packages the model folder.
