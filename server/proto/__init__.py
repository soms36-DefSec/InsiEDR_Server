"""Generated Protobuf bindings and conversion codecs for InsiEDR."""
from __future__ import annotations

import sys
from pathlib import Path

_PROTO_DIR = str(Path(__file__).resolve().parent)
if _PROTO_DIR not in sys.path:
    sys.path.insert(0, _PROTO_DIR)

from . import alert_pb2, config_pb2, telemetry_pb2  # noqa: E402

sys.modules.setdefault("alert_pb2", alert_pb2)
sys.modules.setdefault("config_pb2", config_pb2)
sys.modules.setdefault("telemetry_pb2", telemetry_pb2)

__all__ = ["alert_pb2", "config_pb2", "telemetry_pb2"]
