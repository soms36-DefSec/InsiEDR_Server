"""Validated, tenant-scoped filter contracts and allowlisted query compiler."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from server.api.errors import ForbiddenError, ValidationError
from server.api.deps import OperatorPrincipal
from server.security.tenant_scope import normalize_tenant_id, reject_supplied_tenant

MAX_SEARCH_WINDOW_DAYS = 90
ALLOWED_EVENT_TYPES = {
    "usb",
    "file",
    "process",
    "network",
    "auth",
    "logon",
    "registry",
    "http",
    "dns",
    "driver",
    "lsass",
    "memory",
    "persistence",
    "clipboard",
    "keystroke",
    "wmi",
    "usn",
    "decoy",
    "tamper",
    "telemetry",
}

EVENT_TYPE_COLLECTOR_TERMS: dict[str, tuple[str, ...]] = {
    "usb": ("usb", "device", "devices"),
    "file": ("file", "usn", "decoy"),
    "process": ("process", "lsass", "memory", "driver", "wmi"),
    "network": ("network", "http", "browser", "dns"),
    "auth": ("logon", "auth"),
    "logon": ("logon", "auth"),
    "registry": ("registry", "persistence"),
    "http": ("http", "browser"),
    "dns": ("dns",),
    "driver": ("driver",),
    "lsass": ("lsass",),
    "memory": ("memory",),
    "persistence": ("persistence",),
    "clipboard": ("clipboard",),
    "keystroke": ("keystroke",),
    "wmi": ("wmi",),
    "usn": ("usn",),
    "decoy": ("decoy",),
    "tamper": ("tamper",),
}


# Collector names the agents actually send (Rust CollectorId::as_str in InsiEDR_agent/src/collectors/mod.rs, the
# Python collectors' `name`, and older names still present in stored data). Event-type filters are compiled to an
# exact `collector IN (...)` list: every known name containing one of the EVENT_TYPE_COLLECTOR_TERMS substrings
# (case-insensitive, the old LIKE semantics) plus the bare term. A new collector name that is not listed here is
# not matched by an event-type filter until it is added.
_KNOWN_COLLECTOR_BASE_NAMES: tuple[str, ...] = (
    # Rust agent
    "logon", "network", "devices", "http", "keystroke-collector", "activity-monitor", "clipboard-monitor",
    "named-pipe-monitor", "driver-monitor", "persistence-monitor", "decoy-monitor", "usn-monitor",
    "process-watcher", "file-integrity-monitor", "short-Term_EDR_Feature", "email-monitor", "dns-monitor",
    "lsass-monitor", "wmi-activity", "memory-scanner", "ioa-alerts", "sensor-health", "window-summary",
    "data-movement", "print-monitor",
    # Python agent
    "browser-history", "computed-meta-features", "file-resilience", "file-scanner", "integrity-monitor",
    "network-monitor", "port-monitor", "process-events", "session-monitor", "usb-monitor", "wmi-integrity",
    "devices-feature", "file-feature", "http-feature", "insiedr-clipboard-monitor", "insiedr-process-events",
    # Legacy / generic names seen in stored data and fixtures
    "tamper", "process", "file", "usb", "device", "dns", "memory", "driver", "registry", "auth", "browser",
    "keystroke", "clipboard", "persistence", "wmi", "usn", "decoy", "lsass", "file-monitor", "auth-monitor",
    "process-monitor", "file-collector", "device-collector", "registry-monitor", "auth-burst",
)


def _known_collector_names() -> tuple[str, ...]:
    names: list[str] = []
    for base in _KNOWN_COLLECTOR_BASE_NAMES:
        for variant in (base, base.replace("-", "_"), base.replace("_", "-")):
            if variant not in names:
                names.append(variant)
    return tuple(names)


KNOWN_COLLECTOR_NAMES: tuple[str, ...] = _known_collector_names()


def collector_names_for_event_type(event_type: str) -> tuple[str, ...]:
    """Exact collector names matching an event-type filter (see KNOWN_COLLECTOR_NAMES)."""
    terms = EVENT_TYPE_COLLECTOR_TERMS.get(event_type, (event_type,))
    out: list[str] = []
    for term in terms:
        t = term.lower()
        for name in (term, *KNOWN_COLLECTOR_NAMES):
            if t in name.lower() and name not in out:
                out.append(name)
    return tuple(out)


class TimeRangeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: datetime | None = None
    end: datetime | None = None


class EventFiltersInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint_ids: list[str] = Field(default_factory=list, max_length=100)
    event_types: list[str] = Field(default_factory=list, max_length=32)
    severity_min: int = Field(default=0, ge=0, le=100)
    statuses: list[str] = Field(default_factory=list, max_length=16)
    user_name: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=128)
    process_name: str | None = Field(default=None, max_length=128)


class EventSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None, max_length=64)
    time_range: TimeRangeInput = Field(default_factory=TimeRangeInput)
    filters: EventFiltersInput = Field(default_factory=EventFiltersInput)
    search: str = Field(default="", max_length=256)
    search_scope: Literal["metadata", "payload"] = "metadata"
    sort: Literal["event_time_desc", "event_time_asc"] = "event_time_desc"
    limit: int = Field(default=100, ge=1, le=250)
    cursor: str | None = Field(default=None, max_length=1024)
    snapshot: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def validate_bounds(self) -> "EventSearchRequest":
        start = self.time_range.start
        end = self.time_range.end
        if start and start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end and end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        if start and end:
            if start >= end:
                raise ValueError("time_range.start must precede time_range.end")
            if end - start > timedelta(days=MAX_SEARCH_WINDOW_DAYS):
                raise ValueError(f"time_range cannot exceed {MAX_SEARCH_WINDOW_DAYS} days")
        self.time_range.start = start
        self.time_range.end = end
        return self


class EventAggregateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None, max_length=64)
    time_range: TimeRangeInput = Field(default_factory=TimeRangeInput)
    filters: EventFiltersInput = Field(default_factory=EventFiltersInput)
    search: str = Field(default="", max_length=256)
    interval: Literal["1m", "5m", "10m", "15m", "1h", "2h", "1d"] | None = None


def compile_search_plan(
    principal: OperatorPrincipal,
    req: EventSearchRequest | EventAggregateRequest,
) -> dict[str, Any]:
    """Validate authorization + tenant scope and build normalized query parameters."""
    tenant_id = reject_supplied_tenant(req.tenant_id, principal.tenant_id)
    search_text = req.search.strip()
    search_scope = getattr(req, "search_scope", "metadata")

    if search_scope == "payload" and search_text:
        if not principal.has_permission("events:search_payload"):
            raise ForbiddenError(
                "Role lacks 'events:search_payload' permission for full-payload search",
                status_code=403,
            )

    now = datetime.now(timezone.utc)
    end_dt = req.time_range.end or now
    start_dt = req.time_range.start or (end_dt - timedelta(minutes=15))
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=timezone.utc)
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    if start_dt >= end_dt:
        raise ValidationError("time_range.start must precede time_range.end", status_code=422)
    if end_dt - start_dt > timedelta(days=MAX_SEARCH_WINDOW_DAYS):
        raise ValidationError(
            f"time_range cannot exceed {MAX_SEARCH_WINDOW_DAYS} days",
            status_code=422,
        )

    event_types: list[str] = []
    for raw_et in req.filters.event_types:
        clean_et = raw_et.strip().lower()
        if not clean_et:
            continue
        if clean_et not in ALLOWED_EVENT_TYPES:
            raise ValidationError(f"Unsupported event_type filter: {raw_et}", status_code=422)
        event_types.append(clean_et)

    endpoint_ids = [eid.strip() for eid in req.filters.endpoint_ids if eid and eid.strip()]
    statuses = [st.strip().lower() for st in req.filters.statuses if st and st.strip()]
    user_name = req.filters.user_name.strip() if req.filters.user_name else None
    hostname = req.filters.hostname.strip() if req.filters.hostname else None
    process_name = req.filters.process_name.strip() if req.filters.process_name else None

    window_seconds = (end_dt - start_dt).total_seconds()
    workload = (
        "recent_endpoint_search"
        if (endpoint_ids or hostname) and window_seconds <= 86400
        else "fleet_historical_search"
    )

    return {
        "tenant_id": normalize_tenant_id(tenant_id),
        "start_time": start_dt,
        "end_time": end_dt,
        "endpoint_ids": endpoint_ids,
        "event_types": event_types,
        "severity_min": int(req.filters.severity_min),
        "statuses": statuses,
        "user_name": user_name,
        "hostname": hostname,
        "process_name": process_name,
        "search": search_text,
        "search_scope": search_scope,
        "sort": getattr(req, "sort", "event_time_desc"),
        "limit": getattr(req, "limit", 100),
        "cursor": getattr(req, "cursor", None),
        "snapshot": getattr(req, "snapshot", None),
        "interval": getattr(req, "interval", None),
        "workload": workload,
    }
