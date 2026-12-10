"""Local, single-process JSONL audit trail for the Streamable HTTP gateway."""
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
from threading import Lock
from time import monotonic
from uuid import uuid4

from starlette.datastructures import MutableHeaders


AUDIT_PATH = Path(__file__).resolve().parent / "local-runs" / "audit" / "gateway.jsonl"
MAX_RECORD_BYTES = 1024
diagnostics = logging.getLogger(__name__)


class AuditLog:
    """One writer per gateway. Propagate open, rotation, write and flush errors."""

    def __init__(self, path=AUDIT_PATH, max_bytes=2 * 1024 * 1024, backups=4):
        if max_bytes < 1 or backups < 1:
            raise ValueError("Audit rotation requires positive size and retention")
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backups = backups
        self.lock = Lock()

    def write(self, record, *, durable=False):
        line = (json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        if len(line) > min(MAX_RECORD_BYTES, self.max_bytes):
            raise ValueError("Audit record exceeds size limit")
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                for index in range(self.backups, 0, -1):
                    source = self.path if index == 1 else self.path.with_name(f"{self.path.name}.{index - 1}")
                    if source.exists():
                        source.replace(self.path.with_name(f"{self.path.name}.{index}"))
            with self.path.open("a+b") as stream:
                # A disk-full error or interrupted process may have left a partial line.
                # Appending to it would make the new authorization record unreadable.
                if stream.tell():
                    stream.seek(-1, os.SEEK_END)
                    if stream.read(1) != b"\n":
                        raise OSError("Incomplete audit record")
                stream.write(line)
                if durable:
                    stream.flush()
                    os.fsync(stream.fileno())


@dataclass
class RequestAudit:
    log: AuditLog
    request_id: str = field(default_factory=lambda: str(uuid4()))
    started: float = field(default_factory=monotonic)
    subject: str | None = None
    role: str | None = None
    method: str | None = None
    tool: str | None = None
    arguments: dict | None = None
    command_id: str | None = None
    blocked: bool = False

    def identify(self, principal):
        # A signed subject may itself contain a credential, personal data or control characters.
        self.subject = "sha256:" + sha256(principal.subject.encode("utf-8", "surrogatepass")).hexdigest()
        self.role = principal.role

    def event(self, layer, *, decision=None, code=None, reason=None, outcome=None, durable=False,
              retry_after_seconds=None, original_command_id=None):
        """Call sites supply fixed reasons, validated business fields and known outcomes only."""
        self.blocked |= decision == "BLOCK"
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "requestId": self.request_id, "elapsedMs": round((monotonic() - self.started) * 1000, 2),
            "layer": layer, "decision": decision, "code": code, "reason": reason, "outcome": outcome,
            "subject": self.subject, "role": self.role, "method": self.method,
            "tool": self.tool, "arguments": self.arguments, "commandId": self.command_id,
            "retryAfterSeconds": retry_after_seconds,
            "originalCommandId": original_command_id,
        }
        try:
            self.log.write({k: v for k, v in record.items() if v is not None}, durable=durable)
            return True
        except Exception:
            # Never print the exception or the record. A failed result write cannot undo a command.
            diagnostics.error("Audit write failed requestId=%s layer=%s", self.request_id, layer)
            return False


current_audit: ContextVar[RequestAudit] = ContextVar("current_audit")


class AuditMiddleware:
    def __init__(self, app, log):
        self.app = app
        self.log = log

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        audit = RequestAudit(self.log)
        marker = current_audit.set(audit)

        async def send_with_id(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["X-Request-ID"] = audit.request_id
                status = message["status"]
                if status >= 500:
                    audit.event("http", outcome="ERROR", code=status, reason="server_error")
                elif status >= 400 and not audit.blocked:
                    reason = {413: "body_too_large", 415: "unsupported_media_type",
                              421: "invalid_host", 406: "not_acceptable"}.get(status, "http_request_rejected")
                    audit.event("http_validation", decision="BLOCK", code=status, reason=reason)
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            current_audit.reset(marker)
