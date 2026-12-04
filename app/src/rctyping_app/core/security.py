"""Authentication, SSRF protection, rate limiting, and security helpers."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import socket
import uuid
from typing import Optional
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from rctyping_app.config import settings
from rctyping_app.core.keystore import KeyStore
from rctyping_app.db.models import UserModel
from rctyping_app.db.session import DEFAULT_USER_ID, get_db
from rctyping_common.rate_limit import RateLimiter as _BaseRateLimiter, extract_client_ip

VISITOR_COOKIE_NAME = "rctyping_visitor"


def _is_ip_public(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_registry_url(url: str) -> str:
    """Validate registry URL against SSRF (loopback, private, link-local, metadata IPs)."""
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Registry URL must use http or https")
    if parsed.username or parsed.password:
        raise ValueError("Registry URL must not contain embedded credentials")
    host = parsed.hostname
    if not host:
        raise ValueError("Registry URL must include a valid hostname")

    # Allow the operator-configured default registry URL or explicitly allowlisted hosts
    configured_host = urlparse(settings.registry_url).hostname if settings.registry_url else None
    allowlisted = {h.lower() for h in settings.allowed_registry_hosts}
    if configured_host:
        allowlisted.add(configured_host.lower())

    if host.lower() in allowlisted:
        return cleaned

    if settings.public_mode and parsed.scheme != "https":
        raise ValueError("Public mode requires https:// for custom registry URLs")

    # Resolve DNS and ensure all resolved IPs are public
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise ValueError(f"Could not resolve registry host '{host}': {e}") from e

    if not infos:
        raise ValueError(f"No addresses resolved for registry host '{host}'")

    for info in infos:
        raw_addr = info[4][0]
        if not isinstance(raw_addr, str):
            continue
        # Strip IPv6 zone ID if present
        addr = raw_addr.split("%", 1)[0]
        if not _is_ip_public(addr):
            raise ValueError(f"Registry host '{host}' resolves to a non-public IP address")

    return cleaned


def _extract_owner_token(request: Request) -> Optional[str]:
    token = request.headers.get("X-Owner-Token")
    if token:
        return token.strip()
    auth = request.headers.get("Authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def is_owner_authenticated(request: Request) -> bool:
    """Return True if the request carries the configured owner token."""
    if not settings.owner_token:
        return not settings.public_mode
    provided = _extract_owner_token(request)
    if not provided:
        return False
    return secrets.compare_digest(provided, settings.owner_token)


def require_owner(request: Request) -> str:
    """Require owner authentication when public_mode is enabled or owner_token is configured."""
    if not settings.public_mode and not settings.owner_token:
        return DEFAULT_USER_ID
    if not settings.owner_token:
        raise HTTPException(status_code=503, detail="Owner authentication is not configured")
    provided = _extract_owner_token(request)
    if not provided:
        raise HTTPException(status_code=401, detail="Owner authentication required")
    if not secrets.compare_digest(provided, settings.owner_token):
        raise HTTPException(status_code=403, detail="Invalid owner token")
    return DEFAULT_USER_ID


def _sign_visitor_id(visitor_id: str, secret: bytes) -> str:
    sig = hmac.new(secret, visitor_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{visitor_id}.{sig}"


def _verify_visitor_cookie(cookie_val: str, secret: bytes) -> Optional[str]:
    parts = cookie_val.split(".", 1)
    if len(parts) != 2:
        return None
    visitor_id, sig = parts
    try:
        uuid.UUID(visitor_id)
    except ValueError:
        return None
    expected = hmac.new(secret, visitor_id.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(sig, expected):
        return visitor_id
    return None


def get_keystore_dep() -> KeyStore:
    from rctyping_app.main import app_keystore
    if app_keystore is None:
        raise HTTPException(status_code=503, detail="KeyStore not initialized")
    return app_keystore


def get_current_user_id(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    keystore: KeyStore = Depends(get_keystore_dep),
) -> str:
    """Return current user ID.

    - Local mode (public_mode=False): returns DEFAULT_USER_ID.
    - Public mode (public_mode=True): returns DEFAULT_USER_ID for authenticated owner,
      or an isolated HMAC-signed visitor ID stored in an HttpOnly cookie.
    """
    if not settings.public_mode:
        return DEFAULT_USER_ID

    if settings.owner_token and is_owner_authenticated(request):
        return DEFAULT_USER_ID

    cookie_val = request.cookies.get(VISITOR_COOKIE_NAME)
    visitor_id = _verify_visitor_cookie(cookie_val, keystore.cookie_secret) if cookie_val else None

    if not visitor_id:
        visitor_id = str(uuid.uuid4())
        signed = _sign_visitor_id(visitor_id, keystore.cookie_secret)
        is_https = (
            request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto", "").lower() == "https"
        )
        response.set_cookie(
            key=VISITOR_COOKIE_NAME,
            value=signed,
            httponly=True,
            samesite="lax",
            secure=is_https,
            max_age=60 * 60 * 24 * 30,
        )

    existing = db.query(UserModel).filter(UserModel.id == visitor_id).first()
    if not existing:
        db.add(UserModel(id=visitor_id, display_name="Anonymous Typist"))
        db.commit()

    return visitor_id


class RateLimiter(_BaseRateLimiter):
    """Thread-safe sliding-window rate limiter raising HTTP 429 when exceeded."""

    def check(self, key: str) -> None:
        if not self.allow(key):
            raise HTTPException(status_code=429, detail="Too many requests; please slow down")


def client_ip_from_request(request: Request) -> str:
    return extract_client_ip(
        client_host=request.client.host if request.client else None,
        x_forwarded_for=request.headers.get("x-forwarded-for"),
        trust_proxy_headers=settings.trust_proxy_headers,
    )
