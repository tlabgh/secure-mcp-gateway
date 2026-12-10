"""Local browser client for the existing Secure MCP Gateway. Run with Python."""
import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import time
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx2
import jwt
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
import uvicorn

ORIGIN = "http://127.0.0.1:8080"
GATEWAY = "http://127.0.0.1:8000/mcp"
ASSETS = Path(__file__).resolve().parent / "dashboard"
COOKIE = "j1_web_session"
TTL, MAX_SESSIONS = 900, 32
TRAFFIC, LIGHT, CONTROL = "get_traffic_status", "get_traffic_light_status", "extend_green_time"
LAYERS = {-32602: "Validation", -32003: "RBAC", -32004: "ABAC", -32005: "Audit",
          -32006: "Rate Limiting", -32007: "Replay Protection", -32008: "Kho nonce"}
READ_FIELDS = {"junctionId", "simulationSecond", "simulationLikelyActive", "dataAgeSeconds",
               "vehicleCount", "haltingVehicles", "averageSpeedKmH",
               "trafficLightState", "phaseRemainingSeconds", "phaseIndex"}


def command_id(value):
    prefix = "urn:ngsi-ld:TrafficLightCommand:"
    if isinstance(value, str) and value.startswith(prefix):
        try:
            return prefix + str(UUID(value[len(prefix):]))
        except ValueError:
            pass
    return None


async def gateway_call(token, tool, arguments=None):
    """Perform one SDK operation. Only return selected fields from a received response."""
    status = request_id = None
    result = {"decision": "UNKNOWN", "layer": "Kết nối", "outcome": "UNKNOWN"}

    async def observe(response):
        nonlocal status, request_id
        # A single SDK session also sends initialize and notifications/initialized.
        method = json.loads(response.request.content).get("method") if response.request.method == "POST" else None
        if response.status_code >= 400 or method == ("tools/list" if tool == "tools/list" else "tools/call"):
            status = response.status_code
            request_id = response.headers.get("x-request-id")

    try:
        async with asyncio.timeout(19), httpx2.AsyncClient(
            headers={"Authorization": "Bearer " + token}, trust_env=False, follow_redirects=False,
            timeout=httpx2.Timeout(16, connect=2), event_hooks={"response": [observe]},
        ) as http, Client(streamable_http_client(GATEWAY, http_client=http)) as client:
            try:
                if tool == "tools/list":
                    listed = await client.list_tools()
                    if {TRAFFIC, LIGHT, CONTROL} <= {t.name for t in listed.tools}:
                        result = {"decision": "ALLOW", "layer": "Gateway"}
                else:
                    reply = await client.call_tool(tool, arguments)
                    if reply.is_error:
                        result = {"decision": "UNKNOWN", "layer": "Tool", "outcome": "UNKNOWN"}
                    else:
                        body = reply.structured_content
                        if body is None:
                            body = json.loads(reply.content[0].text)
                        data = body.get("result", body)
                        result = {"decision": "ALLOW", "layer": "Tool"}
                        if tool == CONTROL:
                            outcome = data.get("status", "NOT_SUBMITTED")
                            result["outcome"] = outcome if outcome in {
                                "APPLIED", "REJECTED", "FAILED", "PENDING", "NOT_SUBMITTED"} else "UNKNOWN"
                            result["commandId"] = command_id(data.get("commandId"))
                            for key in ("beforeRemainingSeconds", "afterRemainingSeconds", "executedAtSimSecond"):
                                # Orion initializes these fields to -1 until the bridge records a measurement.
                                if type(data.get(key)) in (int, float) and data[key] >= 0:
                                    result[key] = data[key]
                        elif data.get("success") is True:
                            result["data"] = {k: data[k] for k in READ_FIELDS if k in data}
                        else:
                            result["outcome"] = "ERROR"
            except MCPError as exc:
                layer = LAYERS.get(exc.code)
                if layer:
                    result = {"decision": "BLOCK", "layer": layer, "code": exc.code}
                    info = exc.data if isinstance(exc.data, dict) else {}
                    if exc.code == -32007:
                        result["commandId"] = command_id(info.get("commandId"))
                    if type(info.get("retryAfterSeconds")) is int:
                        result["retryAfterSeconds"] = info["retryAfterSeconds"]
                else:
                    result["code"] = exc.code
    except Exception:
        # Transport/context-manager failures may be exception groups containing headers.
        pass
    if status in (401, 403):
        result = {"decision": "BLOCK", "layer": "Authentication" if status == 401 else "Gateway", "code": status}
    if request_id:
        try:
            result["requestId"] = str(UUID(request_id))
        except ValueError:
            pass
    return result


@dataclass
class Session:
    token: str = field(repr=False)
    profile: str
    expires: float
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    history: deque = field(default_factory=lambda: deque(maxlen=40))
    previous: dict | None = None
    replay_ready: bool = False
    busy: bool = False
    timer: asyncio.TimerHandle | None = None

    def record(self, tool, result, *, replay=False, seconds=None):
        row = {k: v for k, v in result.items() if k != "data"}
        row.update(tool=tool, time=datetime.now(timezone.utc).isoformat(timespec="seconds"), replay=replay)
        if type(seconds) is int and 5 <= seconds <= 15:
            row["seconds"] = seconds
        self.history.appendleft(row)

    def public(self):
        return {"profile": self.profile, "csrf": self.csrf, "history": list(self.history),
                "replayReady": self.replay_ready, "expires": int(self.expires)}


async def body(request):
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(415, "Cần gửi JSON.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 8192:
            raise HTTPException(413, "Nội dung quá dài.")
        raw.extend(chunk)
    try:
        data = json.loads(raw)
        json.dumps(data, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise HTTPException(400, "JSON không hợp lệ.") from None
    if not isinstance(data, dict):
        raise HTTPException(400, "Cần một đối tượng JSON.")
    return data


def create_app():
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    sessions = {}

    def discard(sid):
        item = sessions.pop(sid, None)
        if item:
            item.timer.cancel()
            item.token = ""
            item.previous = None

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        headers = request.headers
        if headers.getlist("host") != ["127.0.0.1:8080"]:
            return JSONResponse({"detail": "Host không hợp lệ."}, 421)
        sid = request.cookies.get(COOKIE, "")
        item = sessions.get(sid)
        if item and item.expires <= time.time():
            discard(sid)
            item = None
        request.state.session = item
        if request.method == "POST":
            expected = item.csrf if item else "login"
            if (headers.getlist("origin") != [ORIGIN] or headers.getlist("x-web-csrf") != [expected]):
                return JSONResponse({"detail": "Nguồn hoặc mã bảo vệ phiên không hợp lệ."}, 403)
        response = await call_next(request)
        response.headers.update({"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                                       "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                                       "base-uri 'none'; form-action 'none'; object-src 'none'"})
        return response

    def require(request):
        if not request.state.session:
            raise HTTPException(401, "Hãy kết nối bằng JWT đã được cấp.")
        return request.state.session

    @app.get("/")
    async def index():
        return FileResponse(ASSETS / "index.html")

    @app.get("/api/session")
    async def session_info(request: Request):
        item = request.state.session
        return item.public() if item else {"profile": None}

    @app.post("/api/login")
    async def login(request: Request):
        obj = await body(request)
        token = obj.get("token")
        if (set(obj) != {"token"} or not isinstance(token, str) or len(token) > 6000
                or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token)):
            raise HTTPException(400, "Định dạng JWT không hợp lệ.")
        result = await gateway_call(token, "tools/list")
        if result["decision"] != "ALLOW":
            return JSONResponse(result, 401 if result["decision"] == "BLOCK" else 503)
        # Gateway just authenticated these exact bytes. Claims below are display and TTL hints only.
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
            expires = min(time.time() + TTL, int(claims["exp"]))
            role, cap = claims["role"], claims["max_extend_seconds"]
        except (KeyError, TypeError, ValueError, jwt.InvalidTokenError):
            raise HTTPException(401, "JWT không khớp phiên Gateway.") from None
        if expires <= time.time():
            raise HTTPException(401, "JWT đã hết hạn.")
        if request.cookies.get(COOKIE, "") not in sessions and len(sessions) >= MAX_SESSIONS:
            raise HTTPException(503, "Số phiên đang mở đã đạt giới hạn.")
        discard(request.cookies.get(COOKIE, ""))
        sid = secrets.token_urlsafe(32)
        profile = "Viewer" if role == "viewer" else f"Operator · {cap} s"
        item = sessions[sid] = Session(token, profile, expires)
        item.timer = asyncio.get_running_loop().call_later(expires - time.time(), discard, sid)
        item.record("tools/list", result)
        response = JSONResponse(item.public())
        response.set_cookie(COOKIE, sid, max_age=max(1, int(expires - time.time())), path="/api",
                            httponly=True, samesite="strict")
        return response

    @app.post("/api/logout")
    async def logout(request: Request):
        discard(request.cookies.get(COOKIE, ""))
        response = JSONResponse({"profile": None})
        response.delete_cookie(COOKIE, path="/api", httponly=True, samesite="strict")
        return response

    @app.post("/api/refresh")
    async def refresh(request: Request):
        item = require(request)
        traffic = await gateway_call(item.token, TRAFFIC, {"junction_id": "J1"})
        item.record(TRAFFIC, traffic)
        light = None
        if traffic["decision"] == "ALLOW":
            light = await gateway_call(item.token, LIGHT, {"junction_id": "J1"})
            item.record(LIGHT, light)
        return {"traffic": traffic, "light": light, "history": list(item.history)}

    @app.post("/api/control")
    async def control(request: Request):
        item = require(request)
        obj = await body(request)
        if set(obj) - {"mode", "extra_seconds"} or obj.get("mode") not in ("new", "replay"):
            raise HTTPException(400, "Thao tác không hợp lệ.")
        replay = obj["mode"] == "replay"
        if item.busy:
            raise HTTPException(409, "Đang chờ kết quả điều khiển.")
        if replay:
            if set(obj) != {"mode"} or not item.replay_ready:
                raise HTTPException(409, "Cần một lệnh APPLIED của phiên này để thử replay.")
            args = item.previous
        else:
            args = {"junction_id": "J1", "nonce": str(uuid4()), "timestamp": int(time.time())}
            if "extra_seconds" in obj:
                args["extra_seconds"] = obj["extra_seconds"]
            item.previous, item.replay_ready = None, False
        item.busy = True
        try:
            result = await gateway_call(item.token, CONTROL, args)
            if not replay and result.get("outcome") == "APPLIED":
                item.previous, item.replay_ready = args, True
            item.record(CONTROL, result, replay=replay, seconds=args.get("extra_seconds"))
            return {"result": result, "replayReady": item.replay_ready, "history": list(item.history)}
        finally:
            item.busy = False

    app.mount("/assets", StaticFiles(directory=ASSETS), name="assets")
    return app


if __name__ == "__main__":
    uvicorn.run(create_app(), host="127.0.0.1", port=8080, proxy_headers=False, access_log=False)
