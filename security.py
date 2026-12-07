"""Local JWT issuance and the two enforcement points of the MCP gateway."""
import argparse
from contextvars import ContextVar
from dataclasses import dataclass
import os
import time

import jwt
from mcp.shared.exceptions import MCPError
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse

ISSUER = "sumo-local-admin"
AUDIENCE = "sumo-j1-gateway"
ORIGIN = "http://127.0.0.1:8000"
READ_TOOLS = frozenset({"get_traffic_status", "get_traffic_light_status"})
PERMISSIONS = {"viewer": READ_TOOLS, "operator": READ_TOOLS | {"extend_green_time"}}


@dataclass(frozen=True)
class Identity:
    subject: str
    role: str


identity: ContextVar[Identity | None] = ContextVar("identity", default=None)


def signing_key():
    key = os.environ.get("MCP_JWT_SECRET", "")
    if len(key.encode()) < 32:
        raise ValueError("MCP_JWT_SECRET requires at least 32 bytes")
    return key


def verify(token, key):
    claims = jwt.decode(token, key, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE,
                        options={"require": ["exp", "iss", "aud", "sub", "role"], "strict_aud": True})
    if not isinstance(claims["sub"], str) or not claims["sub"].strip() or type(claims["exp"]) is not int:
        raise jwt.InvalidTokenError("Invalid identity or expiry")
    if not isinstance(claims["role"], str) or claims["role"] not in PERMISSIONS:
        raise PermissionError
    return Identity(claims["sub"], claims["role"])


class BearerGateway:
    """Authenticate each HTTP request before handing it to the SDK."""

    def __init__(self, app, key):
        self.app = app
        self.key = key

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        if "mcp-session-id" in headers:
            return await PlainTextResponse("Sessions are disabled", 400)(scope, receive, send)
        if headers.getlist("origin") not in ([], [ORIGIN]):
            return await PlainTextResponse("Origin forbidden", 403)(scope, receive, send)
        credentials = headers.getlist("authorization")
        try:
            if len(credentials) != 1:
                raise jwt.InvalidTokenError
            scheme, _, token = credentials[0].partition(" ")
            if scheme.lower() != "bearer" or not token:
                raise jwt.InvalidTokenError
            principal = verify(token, self.key)
        except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError):
            response = PlainTextResponse("Invalid bearer token", 401, headers={"WWW-Authenticate": "Bearer"})
            return await response(scope, receive, send)
        except PermissionError:
            return await PlainTextResponse("Role forbidden", 403)(scope, receive, send)
        marker = identity.set(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            identity.reset(marker)


async def authorize(ctx, call_next):
    """SDK policy hook. The dispatched tool name is checked before its handler."""
    principal = identity.get()
    if principal is None:
        raise MCPError(code=-32001, message="Authentication required")
    if ctx.method == "tools/call":
        name = (ctx.params or {}).get("name")
        if not isinstance(name, str) or name not in PERMISSIONS[principal.role]:
            raise MCPError(code=-32003, message="Tool forbidden")
    return await call_next(ctx)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local administrator: issue a 15-minute demo token")
    parser.add_argument("--subject", required=True)
    parser.add_argument("--role", required=True, choices=PERMISSIONS)
    args = parser.parse_args()
    if not args.subject.strip():
        parser.error("Subject must not be blank")
    print(jwt.encode({"sub": args.subject, "role": args.role, "iss": ISSUER, "aud": AUDIENCE,
                      "exp": int(time.time()) + 900}, signing_key(), algorithm="HS256"))
