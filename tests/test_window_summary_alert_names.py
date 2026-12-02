"""The agent's window-summary alert names must reach the server's detection rules."""
import pytest

from heuristics.detector import detect_insider_threat
from server.risk.pipeline import extract_features_from_payload


def _features(flags=None, peaks=None):
    return extract_features_from_payload({
        "agent_id": "AGENT-1", "hostname": "PC-1", "username": "alice",
        "collected_at": "2026-12-02T00:00:00Z",
        "collectors": [{
            "collector": "window-summary", "status": "success",
            "payload": {"window_id": "w1", "latched_flags": flags or {}, "latched_peaks": peaks or {}, "counters": {}},
        }],
    })


def _ids(features):
    return {d.get("scenario_id") for d in detect_insider_threat(features)["detections"]}


@pytest.mark.parametrize("flags, peaks, scenario", [
    ({"credential_dumping_suspected": True}, None, "S1_CRED_DUMP"),
    ({"memory_threats_detected": True}, None, "S1_INJECTION"),
    (None, {"peak_unbacked_rwx": 2.0}, "S1_INJECTION"),
    ({"decoy_threat_triggered": True}, None, "HONEYTOKEN"),
    ({"dns_tunneling_detected": True}, None, "NETWORK_TUNNELING"),
    (None, {"peak_tunneling_processes": 1.0}, "NETWORK_TUNNELING"),
])
def test_window_summary_alert_fires_its_rule(flags, peaks, scenario):
    assert scenario in _ids(_features(flags, peaks))


def test_quiet_window_fires_nothing():
    flags = {"memory_threats_detected": False, "decoy_threat_triggered": False,
             "dns_tunneling_detected": False, "persistence_modifications_detected": False}
    peaks = {"peak_unbacked_rwx": 0.0, "peak_tunneling_processes": 0.0}
    assert _ids(_features(flags, peaks)) == set()


def test_persistence_flag_feeds_both_canonical_names():
    features = _features({"persistence_modifications_detected": True})
    assert features["modifications_detected"] is True
    assert features["persistence_modification_count"] is True
