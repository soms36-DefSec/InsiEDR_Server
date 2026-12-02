"""Role-Based Access Control (RBAC) policy definitions for InsiEDR SOC."""
from __future__ import annotations

from enum import Enum
from typing import Iterable


class SOCRole(str, Enum):
    SOC_VIEWER = "soc_viewer"
    SOC_ANALYST = "soc_analyst"
    SENIOR_ANALYST = "senior_analyst"
    ADMIN = "admin"
    AUDITOR = "auditor"


VIEWER_PERMISSIONS: frozenset[str] = frozenset({
    "events:read",
    "endpoints:read",
    "alerts:read",
    "saved_views:read",
    "health:read",
    "operator:read",
})

ANALYST_PERMISSIONS: frozenset[str] = VIEWER_PERMISSIONS | frozenset({
    "events:search_payload",
    "alerts:write",
    "cases:read",
    "cases:write",
    "saved_views:write",
    "analyst",
})

SENIOR_ANALYST_PERMISSIONS: frozenset[str] = ANALYST_PERMISSIONS | frozenset({
    "evidence:preserve",
    "exports:create",
    "exports:read",
    "operator:containment",
    "operator:remediation",
})

ADMIN_PERMISSIONS: frozenset[str] = SENIOR_ANALYST_PERMISSIONS | frozenset({
    "admin",
    "policies:write",
    "retention:write",
    "audit:read",
    "operator:write",
})

AUDITOR_PERMISSIONS: frozenset[str] = frozenset({
    "events:read",
    "endpoints:read",
    "alerts:read",
    "cases:read",
    "exports:read",
    "health:read",
    "audit:read",
    "operator:read",
})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    SOCRole.SOC_VIEWER.value: VIEWER_PERMISSIONS,
    SOCRole.SOC_ANALYST.value: ANALYST_PERMISSIONS,
    SOCRole.SENIOR_ANALYST.value: SENIOR_ANALYST_PERMISSIONS,
    SOCRole.ADMIN.value: ADMIN_PERMISSIONS,
    "administrator": ADMIN_PERMISSIONS,
    SOCRole.AUDITOR.value: AUDITOR_PERMISSIONS,
    # Backward-compatible mappings for existing credential strings:
    "operator:read": VIEWER_PERMISSIONS,
    "analyst": ANALYST_PERMISSIONS,
    "operator:write": ADMIN_PERMISSIONS,
    "operator:containment": frozenset({"operator:containment"}),
    "operator:remediation": frozenset({"operator:remediation"}),
}


def expand_permissions(roles: Iterable[str]) -> frozenset[str]:
    """Expand assigned role names and direct permission tokens into effective permissions."""
    perms: set[str] = set()
    for role in roles:
        token = str(role or "").strip()
        if not token:
            continue
        lowered = token.lower()
        if lowered in ROLE_PERMISSIONS:
            perms.update(ROLE_PERMISSIONS[lowered])
        else:
            perms.add(token)
    return frozenset(perms)


def has_permission(roles: Iterable[str], required: str | None) -> bool:
    """Return True when the principal's expanded permissions satisfy `required`."""
    if not required:
        return True
    perms = expand_permissions(roles)
    if "admin" in perms:
        return True
    return required in perms
