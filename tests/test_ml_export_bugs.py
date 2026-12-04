"""ML training exports: features for every event status (bug 3) and no repeated or missing rows when logs arrive
while an export runs (bug 4)."""
import csv
import io
import json
from datetime import datetime, timedelta, timezone

import pytest

from server.api import export
from server.ingestion.models import TelemetryBatch, batch_to_internal_payload


def _payload(status: str) -> dict:
    return batch_to_internal_payload(TelemetryBatch(**{
        "schema_version": 1, "batch_id": "00000000-0000-4000-8000-000000000001", "endpoint_id": "PC-1",
        "agent_epoch": "e1", "hostname": "PC-1", "username": "alice", "sequence_start": 1, "sequence_end": 1,
        "event_count": 1,
        "events": [{
            "event_id": "00000000-0000-4000-8000-000000000002", "sequence": 1,
            "event_time": datetime.now(timezone.utc).isoformat(), "event_type": "window-summary",
            "event_action": "sealed", "status": status, "payload": {"counters": {"dns_queries": 12}},
        }],
    }))


@pytest.mark.parametrize("status", ["success", "critical", "failed"])
def test_every_status_contributes_features(status):
    params = export._extract_parameters(object(), {"payload": _payload(status)})
    assert params["dns_queries"] == 12


class GrowingStore:
    """Newest-first log store that receives a new log after every page, like a live server."""

    def __init__(self, count: int, *, honour_end_time: bool = True) -> None:
        self.base = datetime.now(timezone.utc) - timedelta(minutes=10)
        self.rows = [self._row(f"old-{i:03d}", self.base + timedelta(seconds=i)) for i in range(count)]
        self.honour_end_time = honour_end_time
        self.arrivals = 0

    @staticmethod
    def _row(payload_id: str, received: datetime) -> dict:
        return {"payload_id": payload_id, "received_at": received, "username": "alice", "agent_id": "PC-1",
                "hostname": "PC-1", "payload": {"collectors": []}}

    def list_logs(self, limit, offset, end_time=None, **_filters):
        visible = sorted(self.rows, key=lambda r: (r["received_at"], r["payload_id"]), reverse=True)
        if end_time and self.honour_end_time:
            cutoff = datetime.fromisoformat(end_time)
            visible = [r for r in visible if r["received_at"] <= cutoff]
        page = [dict(r) for r in visible[offset:offset + limit]]
        self.arrivals += 1
        self.rows.append(self._row(f"new-{self.arrivals:03d}", datetime.now(timezone.utc) + timedelta(seconds=1)))
        return page


def _csv_ids(store, limit, monkeypatch):
    monkeypatch.setattr(export, "CHUNK_BATCH_SIZE", 4)
    text = "".join(export._stream_csv_training_dataset(store, {}, limit))
    return [row["payload_id"] for row in csv.DictReader(io.StringIO(text))]


def test_logs_arriving_during_an_export_are_not_repeated_or_skipped(monkeypatch):
    ids = _csv_ids(GrowingStore(10), 1000, monkeypatch)
    assert sorted(ids) == sorted(f"old-{i:03d}" for i in range(10))  # each existing log exactly once
    assert not any(i.startswith("new-") for i in ids)  # logs that arrived later wait for the next export


def test_jsonl_and_xlsx_exports_use_the_same_frozen_window(monkeypatch):
    monkeypatch.setattr(export, "CHUNK_BATCH_SIZE", 4)
    lines = list(export._stream_json_training_dataset(GrowingStore(9), {}, 1000))
    ids = [json.loads(line)["payload_id"] for chunk in lines for line in chunk.splitlines() if line.strip()]
    assert sorted(ids) == sorted(f"old-{i:03d}" for i in range(9))

    data = export._build_excel_training_dataset(GrowingStore(9), {}, 1000, 30, None)
    from openpyxl import load_workbook
    sheet = load_workbook(io.BytesIO(data), read_only=True)["Dataset_Overview"]
    xlsx_ids = [row[6] for row in sheet.iter_rows(min_row=2, values_only=True)]
    assert sorted(xlsx_ids) == sorted(f"old-{i:03d}" for i in range(9))


def test_a_store_that_ignores_the_window_still_never_repeats_a_row(monkeypatch):
    ids = _csv_ids(GrowingStore(10, honour_end_time=False), 1000, monkeypatch)
    assert len(ids) == len(set(ids))


def test_an_explicit_end_time_is_kept():
    assert export._freeze_export_window({"end_time": "2026-12-01T00:00:00+00:00"})["end_time"] == \
        "2026-12-01T00:00:00+00:00"
    assert export._freeze_export_window({})["end_time"]
