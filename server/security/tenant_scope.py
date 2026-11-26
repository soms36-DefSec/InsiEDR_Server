"""Tenant isolation helpers and canonical identifier normalization."""
from __future__ import annotations

import uuid
from typing import Any

from server.api.errors import ForbiddenError
from server.storage.operational_repo import DEFAULT_TENANT_UUID, coerce_uuid

DEFAULT_TENANT_ID = DEFAULT_TENANT_UUID


def normalize_tenant_id(raw: str | None) -> str:
    """Resolve a tenant identifier into a canonical lowercase UUID string."""
    if raw is None:
        return DEFAULT_TENANT_ID
    clean = str(raw).strip()
    if not clean or clean.lower() == "default":
        return DEFAULT_TENANT_ID
    return coerce_uuid("tenant", clean).lower()


def deterministic_analyst_id(actor: str | None) -> str:
    """Derive a stable UUID string for an operator actor identifier."""
    clean = (actor or "anonymous").strip() or "anonymous"
    return coerce_uuid("analyst", clean).lower()


def assert_tenant_access(
    principal_tenant_id: str,
    resource_tenant_id: Any,
    *,
    detail: str = "Cross-tenant access denied",
) -> None:
    """Fail closed with HTTP 403 when a resource belongs to another tenant."""
    if resource_tenant_id is None:
        return
    normalized_resource = normalize_tenant_id(str(resource_tenant_id))
    normalized_principal = normalize_tenant_id(principal_tenant_id)
    if normalized_resource != normalized_principal:
        raise ForbiddenError(detail, status_code=403)


def reject_supplied_tenant(
    supplied_tenant_id: Any,
    principal_tenant_id: str,
) -> str:
    """Never trust client-supplied tenant IDs; deny mismatches with HTTP 403."""
    normalized_principal = normalize_tenant_id(principal_tenant_id)
    if supplied_tenant_id is not None and str(supplied_tenant_id).strip():
        normalized_supplied = normalize_tenant_id(str(supplied_tenant_id))
        if normalized_supplied != normalized_principal:
            raise ForbiddenError("Cross-tenant access denied", status_code=403)
    return normalized_principal
