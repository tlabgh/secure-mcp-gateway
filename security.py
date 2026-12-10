"""Local JWT issuance and the two enforcement points of the MCP gateway."""
import argparse
from contextvars import ContextVar
from dataclasses import dataclass
import os
import re
import time

import jwt
from mcp.shared.exceptions import MCPError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse
from audit import current_audit
from validation import ExtendArguments, validate_arguments, validate_tool_name

ISSUER = "sumo-local-admin"
AUDIENCE = "sumo-j1-gateway"
ORIGIN = "http://127.0.0.1:8000"
READ_TOOLS = frozenset({"get_traffic_status", "get_traffic_light_status"})
PERMISSIONS = {"viewer": READ_TOOLS, "operator": READ_TOOLS | {"extend_green_time"}}


@dataclass(frozen=True)
class Identity:
    issuer: str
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
    return Identity(claims["iss"], claims["sub"], role, frozenset(junctions), limit)


class BearerGateway:
    """Authenticate each HTTP request before handing it to the SDK."""

    def __init__(self, app, key):
        self.app = app
        self.key = key

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        audit = current_audit.get()
        if "mcp-session-id" in headers:
            audit.event("http_validation", decision="BLOCK", code=400, reason="session_header_forbidden")
            return await PlainTextResponse("Sessions are disabled", 400)(scope, receive, send)
        if headers.getlist("origin") not in ([], [ORIGIN]):
            audit.event("http_validation", decision="BLOCK", code=403, reason="origin_forbidden")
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
            audit.event("authentication", decision="BLOCK", code=401, reason="invalid_bearer_token")
            response = PlainTextResponse("Invalid bearer token", 401, headers={"WWW-Authenticate": "Bearer"})
            return await response(scope, receive, send)
        except PermissionError:
            audit.event("authentication", decision="BLOCK", code=403, reason="invalid_role")
            return await PlainTextResponse("Role forbidden", 403)(scope, receive, send)
        marker = identity.set(principal)
        try:
            audit.identify(principal)
            audit.event("authentication", decision="ALLOW")
            await self.app(scope, receive, send)
        finally:
            identity.reset(marker)


def check_attributes(principal, arguments):
    if arguments.junction_id not in principal.allowed_junctions:
        raise MCPError(code=-32004, message="Junction outside permitted scope")
    if isinstance(arguments, ExtendArguments) and arguments.extra_seconds > principal.max_extend_seconds:
        raise MCPError(code=-32004, message="Extension outside permitted range")


async def authorize_tool_call(principal, params, audit, limiter, replay_store):
    name = params.get("name")
    layer = "arguments_validation"
    try:
        validate_tool_name(name)
        audit.tool = name
        layer = "rbac"
        if name not in PERMISSIONS[principal.role]:
            raise MCPError(code=-32003, message="Tool forbidden")
        audit.event(layer, decision="ALLOW")
        layer = "arguments_validation"
        arguments = validate_arguments(name, params)
        audit.arguments = arguments.model_dump(include={"junction_id", "extra_seconds"})
        audit.event(layer, decision="ALLOW")
        layer = "abac"
        check_attributes(principal, arguments)
        audit.event(layer, decision="ALLOW")
    except MCPError as exc:
        # These policy functions return only static messages and known contract field names.
        audit.event(layer, decision="BLOCK", code=exc.code, reason=exc.message)
        raise

    control = isinstance(arguments, ExtendArguments)
    try:
        limiter.admit(principal.issuer, principal.subject, control=control)
    except MCPError as exc:
        audit.event("rate_limit", decision="BLOCK", code=exc.code, reason=exc.data["reason"],
                    retry_after_seconds=exc.data["retryAfterSeconds"])
        raise
    audit.event("rate_limit", decision="ALLOW")
    if not control:
        return
    command_id = f"urn:ngsi-ld:TrafficLightCommand:{audit.request_id}"
    try:
        await run_in_threadpool(replay_store.register, principal.issuer, principal.subject,
                                arguments.nonce, arguments.timestamp, command_id)
    except MCPError as exc:
        audit.event("replay_protection", decision="BLOCK", code=exc.code, reason=exc.message,
                    original_command_id=(exc.data or {}).get("commandId"))
        raise
    audit.command_id = command_id
    if not audit.event("replay_protection", decision="ALLOW", durable=True):
        audit.event("audit", decision="BLOCK", code=-32005, reason="required_audit_unavailable")
        raise MCPError(code=-32005, message="Required control audit unavailable")


async def authorize(ctx, call_next, *, limiter, replay_store):
    """SDK policy hook. Record protocol rejections without echoing SDK error data."""
    principal = identity.get()
    if principal is None:
        raise MCPError(code=-32001, message="Authentication required")
    audit = current_audit.get()
    if ctx.method == "tools/call":
        await authorize_tool_call(principal, ctx.params or {}, audit, limiter, replay_store)
    try:
        return await call_next(ctx)
    except MCPError as exc:
        if exc.code in (-32600, -32601, -32602):
            audit.event("protocol", decision="BLOCK", code=exc.code, reason="invalid_protocol_request")
        else:
            audit.event("protocol", outcome="ERROR", code=exc.code, reason="protocol_error")
        raise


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
