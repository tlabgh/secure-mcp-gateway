"""Local JWT issuance and the two enforcement points of the MCP gateway."""
import argparse
from contextvars import ContextVar
from dataclasses import dataclass
import os
import re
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
    allowed_junctions: frozenset[str]
    max_extend_seconds: int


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
    junctions = claims.get("allowed_junctions")
    limit = claims.get("max_extend_seconds")
    if (not isinstance(junctions, list)
            or any(not isinstance(j, str) or not re.fullmatch(r"J[1-9][0-9]*", j) for j in junctions)
            or len(set(junctions)) != len(junctions)):
        raise jwt.InvalidTokenError("Invalid junction scope")
    role = claims["role"]
    if type(limit) is not int or not (limit == 0 if role == "viewer" else 5 <= limit <= 15):
        raise jwt.InvalidTokenError("Invalid extension limit")
    return Identity(claims["sub"], role, frozenset(junctions), limit)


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


def check_attributes(principal, name, arguments):
    if not isinstance(arguments, dict) or {"allowed_junctions", "max_extend_seconds", "role"} & arguments.keys():
        raise MCPError(code=-32004, message="Invalid tool arguments for policy")
    # Read handlers default to J1. The control handler requires an explicit target.
    junction = arguments.get("junction_id", "J1" if name in READ_TOOLS else None)
    if junction != "J1" or junction not in principal.allowed_junctions:
        raise MCPError(code=-32004, message="Junction outside permitted scope")
    if name == "extend_green_time":
        seconds = arguments.get("extra_seconds")
        if type(seconds) is not int or not 5 <= seconds <= principal.max_extend_seconds:
            raise MCPError(code=-32004, message="Extension outside permitted range")


async def authorize(ctx, call_next):
    """SDK policy hook. The dispatched tool name is checked before its handler."""
    principal = identity.get()
    if principal is None:
        raise MCPError(code=-32001, message="Authentication required")
    if ctx.method == "tools/call":
        name = (ctx.params or {}).get("name")
        if not isinstance(name, str) or name not in PERMISSIONS[principal.role]:
            raise MCPError(code=-32003, message="Tool forbidden")
        check_attributes(principal, name, ctx.params.get("arguments", {}))
    return await call_next(ctx)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local administrator: issue a 15-minute demo token")
    parser.add_argument("--subject", required=True)
    parser.add_argument("--role", required=True, choices=PERMISSIONS)
    parser.add_argument("--max-extend-seconds", type=int, choices=range(5, 16),
                        help="Operator limit per command (default: 15)")
    parser.add_argument("--no-junctions", action="store_true", help="Issue an empty junction scope")
    args = parser.parse_args()
    if not args.subject.strip():
        parser.error("Subject must not be blank")
    if args.role == "viewer" and args.max_extend_seconds is not None:
        parser.error("A viewer cannot extend a phase")
    limit = 0 if args.role == "viewer" else (args.max_extend_seconds or 15)
    print(jwt.encode({"sub": args.subject, "role": args.role, "iss": ISSUER, "aud": AUDIENCE,
                      "allowed_junctions": [] if args.no_junctions else ["J1"],
                      "max_extend_seconds": limit, "exp": int(time.time()) + 900}, signing_key(), algorithm="HS256"))
