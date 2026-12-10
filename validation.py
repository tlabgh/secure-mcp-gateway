"""Validation at the HTTP boundary and for the three J1 tool contracts."""
import json
import time
from typing import Annotated, Literal

from mcp.shared.exceptions import MCPError
from mcp_types import (INVALID_PARAMS, INVALID_REQUEST, PARSE_ERROR, CallToolRequestParams,
                       JSONRPCError, JSONRPCResponse)
from mcp_types.methods import SPEC_CLIENT_METHODS, SPEC_CLIENT_NOTIFICATION_METHODS
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, PlainTextResponse
from audit import current_audit
from replay import check_timestamp

MAX_BODY_BYTES = 64 * 1024
JunctionId = Literal["J1"]
ExtensionSeconds = Annotated[int, Field(strict=True, ge=5, le=15)]
Nonce = Annotated[str, Field(strict=True, min_length=36, max_length=36,
                             pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")]
UnixTimestamp = Annotated[int, Field(strict=True, ge=0, description="Unix timestamp in UTC seconds")]


class ReadArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    junction_id: JunctionId = "J1"


class ExtendArguments(ReadArguments):
    junction_id: JunctionId
    extra_seconds: ExtensionSeconds
    nonce: Nonce
    timestamp: UnixTimestamp


TOOL_ARGUMENTS = {
    "get_traffic_status": ReadArguments,
    "get_traffic_light_status": ReadArguments,
    "extend_green_time": ExtendArguments,
}
CALL_FIELDS = frozenset(field.alias or key for key, field in CallToolRequestParams.model_fields.items())


def validate_tool_name(name):
    if not isinstance(name, str) or name not in TOOL_ARGUMENTS:
        raise MCPError(INVALID_PARAMS, "Unknown tool name")


def validate_arguments(name, params):
    if params.keys() - CALL_FIELDS:
        raise MCPError(INVALID_PARAMS, "Unexpected tools/call parameter")
    try:
        arguments = TOOL_ARGUMENTS[name].model_validate(params.get("arguments", {}))
    except ValidationError as exc:
        # Return only known field names; keep request values and arbitrary keys out of errors.
        problem = exc.errors(include_input=False, include_url=False)[0]
        field = problem["loc"][0] if problem["loc"] else None
        if field in ("junction_id", "extra_seconds", "nonce", "timestamp"):
            raise MCPError(INVALID_PARAMS, f"Invalid or missing {field}") from None
        raise MCPError(INVALID_PARAMS, "Invalid tool arguments or unexpected field") from None
    if isinstance(arguments, ExtendArguments):
        check_timestamp(arguments.timestamp, time.time())
    return arguments


def unique_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON member")
        obj[key] = value
    return obj


def validate_envelope(message):
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise ValueError("Expected a JSON-RPC 2.0 object")
    if "method" in message:
        method = message["method"]
        if not isinstance(method, str) or not method or "result" in message or "error" in message:
            raise ValueError("Invalid request method")
        if "params" in message and not isinstance(message["params"], dict):
            raise ValueError("Expected a params object")
        if "id" in message:
            if type(message["id"]) not in (str, int) or method in SPEC_CLIENT_NOTIFICATION_METHODS:
                raise ValueError("Invalid request ID")
        elif method in SPEC_CLIENT_METHODS:
            raise ValueError("Missing request ID")
    else:
        # Older Streamable HTTP revisions also carry replies from the client.
        if ("result" in message) == ("error" in message) or "params" in message:
            raise ValueError("Invalid reply")
        model = JSONRPCError if "error" in message else JSONRPCResponse
        model.model_validate(message, strict=True)


class ValidatedHTTP:
    """Inspect POST envelopes after the SDK body limiter. Preserve ASGI streaming otherwise."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        request = Request(scope, receive)
        types = request.headers.getlist("content-type")
        if len(types) != 1 or types[0].partition(";")[0].strip().lower() != "application/json":
            return await PlainTextResponse("Expected application/json", 415)(scope, receive, send)
        # The legacy transport compares media types case-sensitively.
        scope = dict(scope, headers=list(scope["headers"]))
        MutableHeaders(scope=scope)["content-type"] = "application/json"
        try:
            body = await request.body()
        except ClientDisconnect:
            current_audit.get().event("http_validation", decision="BLOCK", reason="client_disconnected")
            return
        request_id = None
        try:
            message = json.loads(body.decode("utf-8"), object_pairs_hook=unique_members)
            # Exclude non-finite numbers and unpaired surrogates before either SDK parser.
            json.dumps(message, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, RecursionError):
            error = {"code": PARSE_ERROR, "message": "Invalid UTF-8 JSON"}
        else:
            try:
                validate_envelope(message)
            except ValueError:
                if isinstance(message, dict) and type(message.get("id")) in (str, int):
                    request_id = message["id"]
                error = {"code": INVALID_REQUEST, "message": "Invalid JSON-RPC envelope"}
            else:
                audit = current_audit.get()
                method = message.get("method")
                if method in SPEC_CLIENT_METHODS or method in SPEC_CLIENT_NOTIFICATION_METHODS:
                    audit.method = method
                audit.event("http_validation", decision="ALLOW")
                # Replay the original bounded body once; later receives still see disconnects.
                async def replay():
                    nonlocal body
                    if body is not None:
                        chunk, body = body, None
                        return {"type": "http.request", "body": chunk, "more_body": False}
                    return await receive()

                return await self.app(scope, replay, send)
        current_audit.get().event("http_validation", decision="BLOCK", code=error["code"], reason=error["message"])
        reply = JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error}, status_code=400)
        await reply(scope, receive, send)
