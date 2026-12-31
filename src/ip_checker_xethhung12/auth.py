"""Bearer-token authentication for the REST API."""

from __future__ import annotations

import hmac
import os

READ_TOKEN_ENV = "API_READ_TOKEN"
UPDATE_TOKEN_ENV = "API_UPDATE_TOKEN"


def load_token(env_name: str) -> str | None:
    return os.environ.get(env_name, "").strip() or None


def auth_error(header: str | None, expected: str | None, env_name: str) -> str | None:
    """Return why the request is not authorized, or None if it is.

    The reason is for server logs only and never contains a token value.
    """
    if not expected:
        return f"{env_name} is not configured on the server"
    if not header:
        return "missing Authorization header"
    scheme, _, token = header.strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return "Authorization header is not 'Bearer <token>'"
    if not hmac.compare_digest(token.strip().encode("utf-8"), expected.encode("utf-8")):
        return f"token does not match {env_name}"
    return None

