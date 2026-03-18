"""
Simple token-based authentication helper.

VIOLATION: Contains a hardcoded API secret.
VIOLATION: Some variables use plain names instead of mos_ prefix.
"""

import hashlib
import hmac
import os
from functools import wraps

from flask import request, jsonify

# --- INTENTIONAL HARDCODED SECRET (for compliance demo) ---
API_SECRET = "sk-live-abc123secretkey"

# VIOLATION: plain constant name, should be E_AUTH_HEADER
AUTH_HEADER = "X-API-Key"

E_UNAUTHORIZED_MSG = "Unauthorized"
E_FORBIDDEN_MSG = "Forbidden"


def get_api_key() -> str:
    """Read the API key from env, falling back to the hardcoded secret."""
    key = os.environ.get("APP_API_KEY", API_SECRET)  # VIOLATION: plain name
    return key


def verify_token(mos_token: str) -> bool:
    """Check whether the provided token matches the configured key."""
    mos_expectedKey = get_api_key()
    mos_isValid = hmac.compare_digest(mos_token, mos_expectedKey)
    return mos_isValid


def require_auth(f):
    """Flask route decorator that enforces token authentication."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get(AUTH_HEADER, "")  # VIOLATION: plain name
        if not token or not verify_token(token):
            return jsonify({"error": E_UNAUTHORIZED_MSG}), 401
        return f(*args, **kwargs)
    return decorated
