"""Bearer token check for the gateway's own resource.

The 2026-07-28 authorization spec: servers MUST validate that a token was issued for them
(audience, RFC 8707), MUST NOT accept or transit any other tokens, and tokens MUST NOT travel in
the query string. The gateway verifies the signature with a configured key, requires `aud` to be
its own resource URL, and never forwards the client's token upstream.
"""

from dataclasses import dataclass

import jwt


@dataclass
class AuthConfig:
    audience: str  # the gateway's resource URL, e.g. http://127.0.0.1:8808/mcp
    key: str  # HMAC secret or PEM public key
    algorithm: str = "RS256"  # one algorithm, so a public key can never be tried as an HMAC secret
    issuer: str | None = None


class AuthError(Exception):
    pass


def check_request(cfg: AuthConfig | None, headers, query_params) -> dict | None:
    """Return the token claims, or raise AuthError. With no config the gateway is open (auth is OPTIONAL)."""
    for key in query_params.keys():
        if key.lower() in ("access_token", "token", "bearer", "authorization"):
            raise AuthError("token in query string")
    if cfg is None:
        return None
    values = headers.getlist("authorization")
    if len(values) != 1 or not values[0].lower().startswith("bearer "):
        raise AuthError("missing bearer token")
    token = values[0][7:].strip()
    try:
        return jwt.decode(
            token,
            cfg.key,
            algorithms=[cfg.algorithm],
            audience=cfg.audience,
            issuer=cfg.issuer,
            options={"require": ["exp", "aud"]},
        )
    except jwt.InvalidAudienceError:
        raise AuthError("token audience is not this gateway (passthrough token)") from None
    except jwt.PyJWTError as e:
        raise AuthError(f"invalid token: {e}") from None
