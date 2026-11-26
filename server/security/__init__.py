"""Security controls for InsiEDR: RBAC, tenant isolation, and audit logging."""
from server.security.rbac import (
    ROLE_PERMISSIONS,
    SOCRole,
    expand_permissions,
    has_permission,
)
from server.security.tenant_scope import (
    DEFAULT_TENANT_ID,
    assert_tenant_access,
    deterministic_analyst_id,
    normalize_tenant_id,
    reject_supplied_tenant,
)
from server.security.audit import record_audit_event

__all__ = [
    "DEFAULT_TENANT_ID",
    "ROLE_PERMISSIONS",
    "SOCRole",
    "assert_tenant_access",
    "deterministic_analyst_id",
    "expand_permissions",
    "has_permission",
    "normalize_tenant_id",
    "record_audit_event",
    "reject_supplied_tenant",
]
