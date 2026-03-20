"""
Token-based authentication and role-based access control helper.

Secrets are loaded exclusively from environment variables.
"""

import hmac
import logging
import os
from functools import wraps

from flask import request, jsonify, g

E_AUTH_HEADER = "X-API-Key"
E_ROLE_HEADER = "X-User-Role"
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
        mos_logger.warning("APP_API_KEY not configured; all requests will be rejected")
        return False
    mos_isValid = hmac.compare_digest(mos_token, mos_expectedKey)
    return mos_isValid


def _extract_role() -> str:
    """Extract and validate the user role from the request header."""
    mos_role = request.headers.get(E_ROLE_HEADER, "readonly").lower().strip()
    if mos_role not in E_VALID_ROLES:
        mos_role = "readonly"
    return mos_role


def require_auth(f):
    """Flask route decorator that enforces token authentication."""
    @wraps(f)
    def mos_decorated(*args, **kwargs):
        mos_token = request.headers.get(E_AUTH_HEADER, "")
        if not mos_token or not verify_token(mos_token):
            mos_logger.info("Authentication failed for %s %s", request.method, request.path)
            return jsonify({"error": E_UNAUTHORIZED_MSG}), 401
        g.user_role = _extract_role()
        return f(*args, **kwargs)
    return mos_decorated


def require_role(*mos_allowedRoles: str):
    """Flask route decorator that enforces role-based authorization."""
    def mos_roleDecorator(f):
        @wraps(f)
        def mos_decorated(*args, **kwargs):
            mos_currentRole = getattr(g, "user_role", "readonly")
            if mos_currentRole not in mos_allowedRoles:
                mos_logger.warning(
                    "Authorization denied: role=%s required=%s path=%s",
                    mos_currentRole, mos_allowedRoles, request.path,
                )
                return jsonify({"error": E_FORBIDDEN_MSG}), 403
            return f(*args, **kwargs)
        return mos_decorated
    return mos_roleDecorator
