"""
Token-based authentication and role-based access control helper.

Secrets are loaded exclusively from environment variables.
All auth decisions are logged with user identity, client IP,
requested resource, and action for full audit trail.
"""

import hmac
import logging
import os
from functools import wraps

from flask import request, jsonify, g

E_AUTH_HEADER = "X-API-Key"
E_ROLE_HEADER = "X-User-Role"
E_USER_ID_HEADER = "X-User-Id"
E_UNAUTHORIZED_MSG = "Unauthorized"
E_FORBIDDEN_MSG = "Forbidden"
E_VALID_ROLES = {"admin", "investigator", "monitor", "readonly"}
E_WRITE_ROLES = {"admin", "investigator"}
E_ADMIN_ROLES = {"admin"}

mos_logger = logging.getLogger(__name__)


def get_api_key() -> str:
    """Read the API key from environment variables (required)."""
    mos_key = os.environ.get("APP_API_KEY", "")
    return mos_key


def verify_token(mos_token: str) -> bool:
    """Check whether the provided token matches the configured key."""
    mos_expectedKey = get_api_key()
    if not mos_expectedKey:
        mos_logger.warning("APP_API_KEY not configured")
        return False
    return hmac.compare_digest(mos_token, mos_expectedKey)


def _extract_role() -> str:
    """Extract and validate user role from the request header."""
    mos_role = request.headers.get(E_ROLE_HEADER, "readonly").lower().strip()
    if mos_role not in E_VALID_ROLES:
        mos_role = "readonly"
    return mos_role


def _extract_user_id() -> str:
    """Extract user identifier from the request header."""
    return request.headers.get(E_USER_ID_HEADER, "anonymous")


def _log_auth_event(mos_event: str, mos_granted: bool) -> None:
    """Log an authentication/authorization event with full context."""
    mos_userId = getattr(g, "user_id", "unknown")
    mos_role = getattr(g, "user_role", "unknown")
    mos_clientIp = request.remote_addr or "unknown"
    mos_method = request.method
    mos_path = request.path
    mos_level = logging.INFO if mos_granted else logging.WARNING
    mos_logger.log(
        mos_level,
        "AUTH %s: user=%s role=%s ip=%s action=%s %s granted=%s",
        mos_event, mos_userId, mos_role, mos_clientIp,
        mos_method, mos_path, mos_granted,
    )


def require_auth(f):
    """Flask route decorator that enforces token authentication."""
    @wraps(f)
    def mos_decorated(*args, **kwargs):
        mos_token = request.headers.get(E_AUTH_HEADER, "")
        if not mos_token or not verify_token(mos_token):
            g.user_id = "unauthenticated"
            g.user_role = "none"
            _log_auth_event("AUTHN_FAIL", False)
            return jsonify({"error": E_UNAUTHORIZED_MSG}), 401
        g.user_role = _extract_role()
        g.user_id = _extract_user_id()
        _log_auth_event("AUTHN_OK", True)
        return f(*args, **kwargs)
    return mos_decorated


def require_role(*mos_allowedRoles: str):
    """Flask route decorator that enforces role-based authorization."""
    def mos_roleDecorator(f):
        @wraps(f)
        def mos_decorated(*args, **kwargs):
            mos_currentRole = getattr(g, "user_role", "readonly")
            if mos_currentRole not in mos_allowedRoles:
                _log_auth_event(
                    f"AUTHZ_DENIED(need={','.join(mos_allowedRoles)})", False,
                )
                return jsonify({"error": E_FORBIDDEN_MSG}), 403
            _log_auth_event("AUTHZ_OK", True)
            return f(*args, **kwargs)
        return mos_decorated
    return mos_roleDecorator
