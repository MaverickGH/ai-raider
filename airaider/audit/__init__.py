"""An append-only, hash-chained record of what the agents of a run did."""

from airaider.audit.log import (
    AUDIT_LOG_NAME,
    RUN_RECORD_KEY,
    AuditLog,
    AuditLogError,
    get_active_audit_log,
    set_active_audit_log,
    verify_audit_log,
)
from airaider.audit.redaction import set_redactor


__all__ = [
    "AUDIT_LOG_NAME",
    "RUN_RECORD_KEY",
    "AuditLog",
    "AuditLogError",
    "get_active_audit_log",
    "set_active_audit_log",
    "set_redactor",
    "verify_audit_log",
]
