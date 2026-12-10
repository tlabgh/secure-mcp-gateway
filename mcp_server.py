"""Authenticated Streamable HTTP gateway for the J1 simulation."""
from __future__ import annotations
from datetime import datetime, timezone
from functools import partial, wraps
import time
from mcp.server import MCPServer
from mcp.server.mcpserver.tools import Tool
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
import uvicorn
from audit import AuditLog, AuditMiddleware, current_audit
from rate_limit import RateLimiter
from replay import ReplayStore
from security import BearerGateway, ORIGIN, authorize, signing_key
from validation import MAX_BODY_BYTES, TOOL_ARGUMENTS, ExtensionSeconds, JunctionId, Nonce, UnixTimestamp, ValidatedHTTP
from fiware_api import Orion, TRAFFIC_ID, COMMAND_TYPE, attr, values

def traffic_context() -> dict:
    d = values(Orion().get(TRAFFIC_ID))
    try:
        updated = datetime.fromisoformat(d["updatedAt"].replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - updated).total_seconds()
    except (KeyError, ValueError, TypeError):
        age = float("inf")
    d["dataAgeSeconds"] = round(age, 1) if age != float("inf") else None
    # vi run_demo co the da dung nhung Orion van luu so lieu cu
    d["simulationLikelyActive"] = (
        d.get("simulationStatus") == "RUNNING" and 0 <= age <= 10
    )
    return d


def get_traffic_status(junction_id: JunctionId = "J1") -> dict:
    """Truy van so xe, so xe dung va toc do trung binh tai nga tu J1 tu FIWARE Orion."""
    if junction_id != "J1":
        return {"success": False, "error": "Demo chi co nga tu J1"}
    try:
        d = traffic_context()
        return {"success": True, "junctionId": "J1", "vehicleCount": d.get("vehicleCount"),
                "haltingVehicles": d.get("haltingVehicles"),
                "averageSpeedKmH": d.get("averageSpeedKmH"),
                "simulationSecond": d.get("simulationSecond"),
                "simulationLikelyActive": d["simulationLikelyActive"],
                "dataAgeSeconds": d["dataAgeSeconds"]}
    except OSError:
        return {"success": False, "error": "Khong lay duoc du lieu FIWARE."}


def get_traffic_light_status(junction_id: JunctionId = "J1") -> dict:
    """Truy van trang thai den J1 va so giay con lai cua pha hien tai tu FIWARE Orion."""
    if junction_id != "J1":
        return {"success": False, "error": "Demo chi co nga tu J1"}
    try:
        d = traffic_context()
        return {"success": True, "junctionId": "J1",
                "trafficLightState": d.get("trafficLightState"),
                "phaseRemainingSeconds": d.get("phaseRemainingSeconds"),
                "phaseIndex": d.get("phaseIndex"),
                "simulationSecond": d.get("simulationSecond"),
                "simulationLikelyActive": d["simulationLikelyActive"]}
    except OSError:
        return {"success": False, "error": "Khong lay duoc trang thai den."}


def extend_green_time(junction_id: JunctionId, extra_seconds: ExtensionSeconds,
                      nonce: Nonce, timestamp: UnixTimestamp) -> dict:
    """Yeu cau keo dai pha xanh dang chay 5..15 giay; ghi lenh vao Orion, TraCI thuc thi."""
    if junction_id != "J1":
        return {"success": False, "error": "Demo chi cho phep J1"}
    if type(extra_seconds) is not int or not (5 <= extra_seconds <= 15):
        return {"success": False, "error": "extra_seconds phai la so nguyen trong khoang 5..15"}
    command_id = None
    try:
        d = traffic_context()
        if not d["simulationLikelyActive"]:
            return {"success": False, "error": "SUMO khong chay hoac du lieu Orion da cu. Chay run_demo.py --fiware truoc."}
        run_id = d.get("runId")
        if not run_id:
            return {"success": False, "error": "Khong co runId cua phien SUMO"}
        command_id = current_audit.get().command_id
        if command_id is None:
            raise RuntimeError("Missing audited command ID")
        command = {
            "id": command_id,
            "type": COMMAND_TYPE,
            "junctionId": attr(junction_id),
            "extraSeconds": attr(extra_seconds),
            "runId": attr(run_id),
            "commandStatus": attr("PENDING"),
            "requestedAt": attr(datetime.now(timezone.utc).isoformat()),
            "resultMessage": attr("Waiting for simulator"),
            "beforeRemainingSeconds": attr(-1.0),
            "afterRemainingSeconds": attr(-1.0),
            "executedAtSimSecond": attr(-1.0),
        }
        orion = Orion()
        orion.create(command)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            time.sleep(0.25)
            value = values(orion.get(command_id))
            status = value.get("commandStatus")
            if status in {"APPLIED", "REJECTED", "FAILED"}:
                return {"success": status == "APPLIED", "status": status, "commandId": command_id,
                        "junctionId": junction_id, "extraSeconds": extra_seconds,
                        "message": ("TraCI khong xac nhan duoc ket qua dieu khien."
                                    if status == "FAILED" else value.get("resultMessage")),
                        "beforeRemainingSeconds": value.get("beforeRemainingSeconds"),
                        "afterRemainingSeconds": value.get("afterRemainingSeconds"),
                        "executedAtSimSecond": value.get("executedAtSimSecond")}
        return {"success": False, "status": "PENDING", "commandId": command_id,
                "message": "Chua nhan duoc xac nhan trong 12 giay; khong duoc coi la da thuc thi."}
    except OSError:
        if command_id is not None:
            return {"success": False, "status": "UNKNOWN", "commandId": command_id,
                    "message": "Chua xac nhan ket qua. Doi chieu commandId trong Orion truoc khi thu lai."}
        return {"success": False, "error": "Loi ket noi FIWARE."}


def validated_tool(handler):
    @wraps(handler)
    def audited_handler(*args, **kwargs):
        audit = current_audit.get()
        try:
            data = handler(*args, **kwargs)
        except Exception:
            audit.event("tool", outcome="UNKNOWN" if audit.command_id else "ERROR", reason="handler_error")
            # Keep internal exception details out of the SDK's own error handling.
            raise RuntimeError("Tool execution failed. Check Gateway audit.") from None
        if audit.command_id:
            status = data.get("status")
            outcome = status if status in ("APPLIED", "REJECTED", "FAILED", "PENDING", "UNKNOWN") else "NOT_SUBMITTED"
        else:
            outcome = "SUCCESS" if data.get("success") is True else "ERROR"
        audit.event("tool", outcome=outcome)
        return data

    tool = Tool.from_function(audited_handler)
    tool.parameters = TOOL_ARGUMENTS[tool.name].model_json_schema()
    return tool


def create_app(audit_log=None, *, limiter=None, replay_store=None):
    if limiter is None:
        limiter = RateLimiter.from_env()
    if replay_store is None:
        replay_store = ReplayStore()
    policy = partial(authorize, limiter=limiter, replay_store=replay_store)
    mcp = MCPServer("SUMO FIWARE MCP Demo", middleware=[policy],
                    tools=[validated_tool(handler) for handler in
                           (get_traffic_status, get_traffic_light_status, extend_green_time)])
    transport = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                          allowed_hosts=["127.0.0.1:8000"], allowed_origins=[ORIGIN])
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, transport_security=transport)
    gateway = BearerGateway(RequestBodyLimitMiddleware(ValidatedHTTP(app), MAX_BODY_BYTES), signing_key())
    return AuditMiddleware(gateway, audit_log if audit_log is not None else AuditLog())


if __name__ == "__main__":
    uvicorn.run(create_app(), host="127.0.0.1", port=8000, proxy_headers=False, access_log=False)
