"""Loopback HTTP tests with an instrumented Orion boundary (no Docker required)."""
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import socket
import threading
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

import jwt
import requests
import uvicorn
from audit import AuditLog
from mcp_server import create_app
from mcp.shared.exceptions import MCPError
from rate_limit import RATE_LIMIT_CODE, RateLimiter
from replay import REPLAY_CODE, REPLAY_STORE_CODE, ReplayStore, check_timestamp
from security import AUDIENCE, ISSUER
from validation import MAX_BODY_BYTES


def control_args(**changes):
    return {"junction_id": "J1", "extra_seconds": 10, "nonce": str(uuid4()), "timestamp": int(time.time()), **changes}


@contextmanager
def running_gateway(app):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="critical", proxy_headers=False))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started:
                if not worker.is_alive() or time.monotonic() >= deadline:
                    raise RuntimeError("Gateway did not start")
                time.sleep(.02)
            yield f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        finally:
            server.should_exit = True
            worker.join(timeout=5)


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = secrets.token_urlsafe(48)
        directory = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.audit = AuditLog(directory / "gateway.jsonl")
        cls.replay_store = ReplayStore(directory / "replay.sqlite3")
        cls.clock = Mock(return_value=0.0)
        limiter = RateLimiter(clock=cls.clock, read_limit=2)
        with patch.dict(os.environ, MCP_JWT_SECRET=cls.key):
            app = create_app(audit_log=cls.audit, limiter=limiter, replay_store=cls.replay_store)
        cls.url = cls.enterClassContext(running_gateway(app))

    def setUp(self):
        # A fresh window for each HTTP test on the same long-lived server.
        self.clock.return_value += 61

    def token(self, key=None, alg="HS256", omit=None, **changes):
        claims = {"sub": "demo", "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300,
                  "role": "viewer", "allowed_junctions": ["J1"],
                  "max_extend_seconds": 15 if changes.get("role") == "operator" else 0, **changes}
        if omit:
            del claims[omit]
        return jwt.encode(claims, key or self.key, algorithm=alg)

    def post(self, token, *, url=None, **kwargs):
        headers = {"Host": "127.0.0.1:8000", "Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json", **kwargs.pop("headers", {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return requests.post(url or self.url, timeout=5, headers=headers, **kwargs)

    def call(self, token=None, name="extend_green_time", args=None, *, url=None, **headers):
        if args is None:
            args = control_args() if name == "extend_green_time" else {"junction_id": "J1"}
        return self.post(token, url=url, headers=headers, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})

    def events(self, response):
        request_id = response.headers["X-Request-ID"]
        self.assertEqual(UUID(request_id).version, 4)
        rows = map(json.loads, self.audit.path.read_text(encoding="ascii").splitlines())
        return [r for r in rows if r["requestId"] == request_id]

    @patch("mcp_server.Orion")
    def test_audit_control_decision_precedes_creation_and_links_result(self, orion):
        def check_before_create(entity):
            rows = [json.loads(line) for line in self.audit.path.read_text(encoding="ascii").splitlines()]
            self.assertEqual((rows[-1]["layer"], rows[-1]["decision"], rows[-1]["commandId"]),
                             ("replay_protection", "ALLOW", entity["id"]))

        orion.return_value.create.side_effect = check_before_create
        for outcome in ("APPLIED", "REJECTED", "FAILED"):
            with self.subTest(outcome=outcome):
                state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "simulationStatus": "RUNNING",
                         "runId": "test"}
                orion.return_value.get.side_effect = [state, {"commandStatus": outcome}]
                response = self.call(self.token(role="operator"), **{"X-Request-ID": "client-id"})
                result = json.loads(response.json()["result"]["content"][0]["text"])
                rows = self.events(response)
                self.assertEqual([r["layer"] for r in rows],
                                 ["authentication", "http_validation", "rbac", "arguments_validation", "abac",
                                  "rate_limit", "replay_protection", "tool"])
                self.assertEqual([r["decision"] for r in rows[:-1]], ["ALLOW"] * 7)
                self.assertNotIn("decision", rows[-1])
                self.assertEqual((result["status"], rows[-1]["outcome"]), (outcome, outcome))
                self.assertEqual(rows[-1]["commandId"], result["commandId"])
                self.assertEqual(rows[-1]["arguments"], {"junction_id": "J1", "extra_seconds": 10})
                self.assertTrue(all(r["role"] == "operator" for r in rows))
                self.assertEqual(rows[-1]["subject"], "sha256:" + sha256(b"demo").hexdigest())
                self.assertEqual(datetime.fromisoformat(rows[-1]["timestamp"]).utcoffset().total_seconds(), 0)
                durations = [r["elapsedMs"] for r in rows]
                self.assertEqual(durations, sorted(durations))

    @patch("mcp_server.Orion")
    def test_audit_blocks_and_excludes_unverified_inputs(self, orion):
        sentinel = "PRIVATE_SENTINEL\r\n" + "X" * 500
        token = self.token(sub=sentinel)
        forged = self.token(key=secrets.token_urlsafe(48), sub=sentinel)
        for response, layer, code in (
            (self.call(forged), "authentication", 401),
            (self.call(token), "rbac", -32003),
            (self.call(token, name=sentinel), "arguments_validation", -32602),
            (self.call(token, name="get_traffic_status", args={"junk": sentinel}), "arguments_validation", -32602),
            (self.call(self.token(role="operator", max_extend_seconds=8)), "abac", -32004),
            (self.post(token, data=b'{"PRIVATE_SENTINEL"'), "http_validation", -32700),
            (self.post(token, json=[]), "http_validation", -32600),
            (self.post(token, data=b"x" * (MAX_BODY_BYTES + 1)), "http_validation", 413),
            (self.call(token, **{"Content-Type": "text/plain"}), "http_validation", 415),
            (self.call(token, **{"Host": "example.invalid"}), "http_validation", 421),
        ):
            with self.subTest(layer=layer, code=code):
                rows = self.events(response)
                block = rows[-1]
                self.assertEqual((block["decision"], block["layer"], block["code"]), ("BLOCK", layer, code))
                self.assertTrue(block["reason"])
                self.assertNotIn("commandId", block)
                if layer != "abac":
                    self.assertNotIn("arguments", block)
                if layer == "authentication":
                    self.assertNotIn("subject", block)
                    self.assertNotIn("role", block)
                if layer == "rbac":
                    self.assertEqual(block["subject"], "sha256:" + sha256(sentinel.encode()).hexdigest())
        orion.assert_not_called()
        lines = self.audit.path.read_text(encoding="ascii")
        for secret in (token, forged, self.key, "PRIVATE_SENTINEL", "Authorization", "Bearer "):
            self.assertNotIn(secret, lines)
        self.assertTrue(all(len(line) < 1024 for line in lines.splitlines()))

    @patch("mcp_server.Orion")
    def test_audit_durable_write_failure_blocks_before_orion(self, orion):
        args = control_args()
        token = self.token(role="operator")
        with patch("audit.os.fsync", side_effect=OSError("disk unavailable")), self.assertLogs("audit", "ERROR"):
            response = self.call(token, args=args)
        self.assertEqual(response.json()["error"]["code"], -32005)
        self.assertEqual(self.events(response)[-1]["decision"], "BLOCK")
        self.assertEqual(self.call(token, args=args).json()["error"]["code"], REPLAY_CODE)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_audit_incomplete_line_blocks_control_without_overwriting_evidence(self, orion):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "gateway.jsonl"
            partial = b'{"timestamp":'
            path.write_bytes(partial)
            with patch.object(self.audit, "path", path), self.assertLogs("audit", "ERROR"):
                response = self.call(self.token(role="operator"))
            self.assertEqual(response.json()["error"]["code"], -32005)
            self.assertEqual(path.read_bytes(), partial)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_audit_result_write_failure_preserves_applied_and_id(self, orion):
        write = self.audit.write

        def fail_result(record, **options):
            if record["layer"] == "tool":
                raise OSError("PRIVATE_ERROR")
            write(record, **options)

        state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "simulationStatus": "RUNNING", "runId": "test"}
        orion.return_value.get.side_effect = [state, {"commandStatus": "APPLIED"}]
        with patch.object(self.audit, "write", side_effect=fail_result), self.assertLogs("audit", "ERROR") as messages:
            response = self.call(self.token(role="operator"))
        result = json.loads(response.json()["result"]["content"][0]["text"])
        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "APPLIED")
        self.assertEqual(self.events(response)[-1]["commandId"], result["commandId"])
        self.assertIn(response.headers["X-Request-ID"], messages.output[0])
        self.assertNotIn("PRIVATE_ERROR", messages.output[0])
        orion.return_value.create.assert_called_once()

    @patch("mcp_server.Orion")
    def test_audit_unknown_after_command_submission(self, orion):
        state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "simulationStatus": "RUNNING", "runId": "test"}
        orion.return_value.get.side_effect = [state, requests.ConnectionError("PRIVATE_ERROR")]
        args = control_args()
        token = self.token(role="operator")
        response = self.call(token, args=args)
        result = json.loads(response.json()["result"]["content"][0]["text"])
        self.assertEqual((result["status"], self.events(response)[-1]["outcome"]), ("UNKNOWN", "UNKNOWN"))
        self.assertEqual(result["commandId"], orion.return_value.create.call_args.args[0]["id"])
        orion.reset_mock()
        duplicate = self.call(token, args=args).json()["error"]
        self.assertEqual((duplicate["code"], duplicate["data"]["commandId"]), (REPLAY_CODE, result["commandId"]))
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_audit_concurrent_read_requests_keep_distinct_identities(self, orion):
        orion.return_value.get.return_value = {}
        subjects = ["reader-1", "reader-2", "reader-3"]

        def read(subject):
            return self.call(self.token(sub=subject), "get_traffic_status", {})

        with ThreadPoolExecutor(max_workers=3) as pool:
            responses = list(pool.map(read, subjects))
        self.assertEqual(len({r.headers["X-Request-ID"] for r in responses}), 3)
        for subject, response in zip(subjects, responses):
            rows = self.events(response)
            self.assertTrue(all(r["subject"] == "sha256:" + sha256(subject.encode()).hexdigest() for r in rows))
            self.assertEqual((rows[-1]["outcome"], rows[-1]["arguments"]), ("SUCCESS", {"junction_id": "J1"}))

    def test_audit_size_rotation_and_retention(self):
        with TemporaryDirectory() as directory:
            store = AuditLog(Path(directory) / "test.jsonl", max_bytes=18, backups=2)
            for i in range(12):
                store.write({"i": i})
            with self.assertRaises(ValueError):
                store.write({"too_large": "x" * 1024})
            files = sorted(Path(directory).iterdir())
            self.assertEqual([p.name for p in files], ["test.jsonl", "test.jsonl.1", "test.jsonl.2"])
            retained = []
            for path in reversed(files):
                self.assertLessEqual(path.stat().st_size, 18)
                retained.extend(json.loads(line)["i"] for line in path.read_text().splitlines())
            self.assertEqual(retained, list(range(6, 12)))

    def test_audit_records_protocol_rejection(self):
        response = self.post(self.token(), json={"jsonrpc": "2.0", "id": 1, "method": "unsupported"})
        error = response.json()["error"]
        block = self.events(response)[-1]
        self.assertEqual((block["layer"], block["decision"], block["code"]), ("protocol", "BLOCK", error["code"]))

    @patch("mcp_server.Orion")
    def test_replay_validation_rejects_missing_malformed_or_stale_fields(self, orion):
        args = control_args()
        invalid = [{k: v for k, v in args.items() if k != field} for field in ("nonce", "timestamp")]
        for value in (None, True, 123, [], "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", args["nonce"].replace("-", ""),
                      "{"+args["nonce"]+"}", str(UUID(args["nonce"], version=1)), args["nonce"] + "\n"):
            invalid.append({**args, "nonce": value})
        for value in (True, None, str(args["timestamp"]), float(args["timestamp"]), args["timestamp"]-121,
                      args["timestamp"]+60):
            invalid.append({**args, "timestamp": value})
        token = self.token(role="operator")
        for i, bad in enumerate(invalid):
            with self.subTest(case=i):
                reply = self.call(token, args=bad)
                self.assertEqual(reply.json()["error"]["code"], -32602)
                self.assertEqual(self.events(reply)[-1]["layer"], "arguments_validation")
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_duplicate_with_changed_arguments_and_timestamp_and_rate_precedence(self, orion):
        args = control_args()
        token = self.token(role="operator")
        orion.return_value.get.side_effect = [
            {"updatedAt": datetime.now(timezone.utc).isoformat(), "runId": "test", "simulationStatus": "RUNNING"},
            {"commandStatus": "APPLIED"}]
        first = self.call(token, args=args)
        command_id = self.events(first)[-1]["commandId"]
        self.assertEqual(self.events(first)[-1]["outcome"], "APPLIED")
        orion.return_value.create.assert_called_once()
        orion.reset_mock()
        for changes in ({"extra_seconds": 15}, {"timestamp": args["timestamp"]-1}):
            reply = self.call(self.token(role="operator", jti="renewed"), args={**args, **changes})
            error = reply.json()["error"]
            self.assertEqual((error["code"], error["data"]["commandId"]), (REPLAY_CODE, command_id))
            rows = self.events(reply)
            self.assertEqual((rows[-1]["layer"], rows[-1]["decision"], rows[-1]["reason"]),
                             ("replay_protection", "BLOCK", "nonce_already_registered"))
            self.assertEqual(rows[-1]["originalCommandId"], command_id)
            self.assertFalse(any("commandId" in r or r["layer"] == "tool" for r in rows))
            self.assertNotIn(args["nonce"], json.dumps(rows))
        self.assertEqual(self.call(token, args=args).json()["error"]["code"], RATE_LIMIT_CODE)
        orion.assert_not_called()

    def new_gateway(self, path):
        with patch.dict(os.environ, MCP_JWT_SECRET=self.key):
            return running_gateway(create_app(audit_log=self.audit, limiter=RateLimiter(), replay_store=ReplayStore(path)))

    @patch("mcp_server.Orion")
    def test_gateway_restart_rejects_same_action_with_new_token(self, orion):
        args = control_args()
        orion.return_value.get.return_value = {"simulationStatus": "STOPPED"}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "replay.sqlite3"
            with self.new_gateway(path) as url:
                reply = self.call(self.token(role="operator"), args=args, url=url)
                self.assertIn("result", reply.json())
            command_id = self.events(reply)[-1]["commandId"]
            orion.reset_mock()
            with self.new_gateway(path) as url:
                reply = self.call(self.token(role="operator", jti="rotated"), args=args, url=url)
                self.assertEqual(reply.json()["error"]["data"]["commandId"], command_id)
                self.assertEqual(reply.json()["error"]["code"], REPLAY_CODE)
                orion.assert_not_called()
                self.assertIn("result", self.call(self.token(role="operator", sub="other"), args=args, url=url).json())

    @patch("mcp_server.Orion")
    def test_concurrent_same_action_on_two_gateway_instances_creates_one_command(self, orion):
        args, token = control_args(), self.token(role="operator")
        orion.return_value.get.side_effect = [
            {"updatedAt": datetime.now(timezone.utc).isoformat(), "runId": "test", "simulationStatus": "RUNNING"},
            {"commandStatus": "APPLIED"}]
        barrier = threading.Barrier(2)

        def send(url):
            barrier.wait(timeout=5)
            return self.call(token, args=args, url=url)

        with self.new_gateway(self.replay_store.path) as second_url, ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(send, (self.url, second_url)))
        allowed, = [r for r in replies if "result" in r.json()]
        denied, = [r for r in replies if "error" in r.json()]
        self.assertEqual(self.events(allowed)[-1]["outcome"], "APPLIED")
        self.assertEqual(denied.json()["error"]["code"], REPLAY_CODE)
        self.assertEqual(denied.json()["error"]["data"]["commandId"], self.events(allowed)[-1]["commandId"])
        self.assertEqual(orion.return_value.get.call_count, 2)
        orion.return_value.create.assert_called_once()

    @patch("mcp_server.Orion")
    def test_replay_storage_errors_block_only_control(self, orion):
        token = self.token(role="operator")
        with TemporaryDirectory() as directory, patch.object(self.replay_store, "path", Path(directory) / "db"):
            self.replay_store.path.write_bytes(b"invalid sqlite database")
            reply = self.call(token)
            self.assertEqual(reply.json()["error"]["code"], REPLAY_STORE_CODE)
            self.assertEqual(self.events(reply)[-1]["reason"], "replay_store_unavailable")
            orion.assert_not_called()
            orion.return_value.get.return_value = {}
            for name in ("get_traffic_status", "get_traffic_light_status"):
                self.assertIn("result", self.call(token, name).json())

    @patch("mcp_server.Orion")
    def test_replay_capacity_retains_live_entries(self, orion):
        args, token = control_args(), self.token(role="operator")
        with TemporaryDirectory() as directory, patch.object(self.replay_store, "path", Path(directory) / "db"), \
                patch.object(self.replay_store, "max_entries", 1):
            orion.return_value.get.return_value = {"simulationStatus": "STOPPED"}
            self.assertIn("result", self.call(token, args=args).json())
            orion.reset_mock()
            full = self.call(token)
            self.assertEqual((full.json()["error"]["code"], self.events(full)[-1]["reason"]),
                             (REPLAY_STORE_CODE, "replay_store_full"))
            self.assertEqual(self.call(token, args=args).json()["error"]["code"], REPLAY_CODE)
            orion.assert_not_called()

    @patch("mcp_server.Orion", side_effect=RuntimeError("test handler error"))
    def test_handler_exception_keeps_nonce_registered(self, orion):
        args, token = control_args(), self.token(role="operator")
        first = self.call(token, args=args)
        self.assertTrue(first.json()["result"]["isError"])
        self.assertEqual(self.events(first)[-1]["outcome"], "UNKNOWN")
        self.assertEqual(self.call(token, args=args).json()["error"]["code"], REPLAY_CODE)
        orion.assert_called_once()

    @patch("mcp_server.Orion")
    def test_internal_errors_are_redacted_at_tool_boundary(self, orion):
        token = self.token(role="operator")
        marker = "PRIVATE_CERT_PATH_FIXTURE"
        for name, failure in (("get_traffic_status", requests.ConnectionError(marker)),
                              ("get_traffic_light_status", OSError(marker)),
                              ("extend_green_time", OSError(marker)),
                              ("extend_green_time", RuntimeError(marker))):
            orion.side_effect = failure
            reply = self.call(token, name)
            self.assertEqual(self.events(reply)[-1]["layer"], "tool")
            self.assertNotIn(marker, reply.text)
            self.assertNotIn(marker, json.dumps(self.events(reply)))
            if isinstance(failure, RuntimeError):
                self.assertTrue(reply.json()["result"]["isError"])
                self.assertEqual(self.events(reply)[-1]["outcome"], "UNKNOWN")
                self.assertIn(reply.headers["X-Request-ID"], self.events(reply)[-1]["commandId"])

    @patch("mcp_server.Orion")
    def test_shared_read_window_across_tokens_and_discovery(self, orion):
        first, renewed = self.token(jti="first"), self.token(jti="renewed")
        self.assertNotEqual(first, renewed)
        orion.return_value.get.return_value = {}
        for token, name in ((first, "get_traffic_status"), (renewed, "get_traffic_light_status")):
            self.assertIn("result", self.call(token, name).json())
        orion.reset_mock()
        self.clock.return_value += 59.25
        response = self.call(renewed, "get_traffic_status")
        self.assertEqual(response.status_code, 200)
        error = response.json()["error"]
        self.assertEqual(error["code"], RATE_LIMIT_CODE)
        self.assertEqual(error["data"], {"reason": "read_per_identity", "retryAfterSeconds": 1})
        event = self.events(response)[-1]
        self.assertEqual((event["decision"], event["layer"], event["reason"], event["retryAfterSeconds"]),
                         ("BLOCK", "rate_limit", "read_per_identity", 1))
        self.assertEqual(event["subject"], "sha256:" + sha256(b"demo").hexdigest())
        self.assertEqual((event["role"], event["tool"]), ("viewer", "get_traffic_status"))
        init = self.post(renewed, json={"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
        self.assertIn("result", init.json())
        notice = self.post(renewed, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(notice.status_code, 202)
        listed = self.post(renewed, json={"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        self.assertEqual(len(listed.json()["result"]["tools"]), 3)
        orion.assert_not_called()
        self.clock.return_value += .75
        self.assertIn("result", self.call(renewed, "get_traffic_light_status").json())

    @patch("mcp_server.Orion")
    def test_control_quota_charges_admissions_only_and_blocks_before_orion(self, orion):
        operator = self.token(role="operator")
        for response, expected in ((self.call(self.token()), -32003),
                                   (self.call(operator, args=control_args(extra_seconds=True)), -32602),
                                   (self.call(self.token(role="operator", allowed_junctions=[])), -32004)):
            self.assertEqual(response.json()["error"]["code"], expected)
        orion.assert_not_called()
        for status in ("REJECTED", "UNKNOWN", "APPLIED"):
            state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "runId": "test", "simulationStatus": "RUNNING"}
            result = requests.ConnectionError() if status == "UNKNOWN" else {"commandStatus": status}
            orion.return_value.get.side_effect = [state, result]
            reply = self.call(operator)
            self.assertEqual(self.events(reply)[-1]["outcome"], status)
        self.assertEqual(orion.return_value.create.call_count, 3)
        orion.reset_mock()
        denied = self.call(self.token(role="operator", jti="renewed"))
        self.assertEqual(denied.json()["error"]["data"], {"reason": "control_per_identity", "retryAfterSeconds": 60})
        rows = self.events(denied)
        self.assertEqual(rows[-1]["code"], RATE_LIMIT_CODE)
        self.assertFalse(any("commandId" in r or r["layer"] == "tool" for r in rows))
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_concurrent_http_control_shares_junction_quota(self, orion):
        orion.return_value.get.return_value = {"simulationStatus": "STOPPED"}
        subjects = ["alice", "bob", "carol"] * 3
        barrier = threading.Barrier(len(subjects))

        def submit(subject):
            token = self.token(sub=subject, role="operator")
            barrier.wait(timeout=5)
            return self.call(token)

        with ThreadPoolExecutor(max_workers=len(subjects)) as pool:
            replies = list(pool.map(submit, subjects))
        accepted = [r for r in replies if "result" in r.json()]
        denied = [r.json()["error"] for r in replies if "error" in r.json()]
        self.assertEqual((len(accepted), len(denied)), (6, 3))
        self.assertTrue(all(e["code"] == RATE_LIMIT_CODE and e["data"]["reason"] == "control_j1" for e in denied))
        self.assertEqual(orion.call_count, 6)
        orion.return_value.create.assert_not_called()

    @patch("mcp_server.Orion")
    def test_invalid_credentials_never_reach_orion(self, orion):
        cases = [(None, 401), (self.token(key=secrets.token_urlsafe(48)), 401),
                 (self.token(exp=int(time.time()) - 1), 401), (self.token(alg="HS384"), 401),
                 (self.token(iss="other"), 401), (self.token(aud="other"), 401),
                 (self.token(sub=" "), 401), (self.token(role="admin"), 403)]
        cases.extend((self.token(omit=claim), 401) for claim in ("exp", "iss", "aud", "sub", "role"))
        for index, (token, expected) in enumerate(cases):
            with self.subTest(case=index):
                self.assertEqual(self.call(token).status_code, expected)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_viewer_control_denied_before_orion(self, orion):
        response = self.call(self.token())
        self.assertEqual(response.json()["error"]["code"], -32003)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_origin_host_and_session(self, orion):
        for headers, expected in [({"Origin": "http://example.invalid"}, 403),
                                  ({"Host": "example.invalid"}, 421),
                                  ({"Mcp-Session-Id": "unused"}, 400)]:
            self.assertEqual(self.call(self.token(role="operator"), **headers).status_code, expected)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_permitted_tool_calls(self, orion):
        state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "runId": "test",
                 "simulationStatus": "RUNNING", "trafficLightState": "Gr", "vehicleCount": 4}
        orion.return_value.get.side_effect = [state, state, state, {"commandStatus": "APPLIED"}]
        for name in ("get_traffic_status", "get_traffic_light_status"):
            result = self.call(self.token(), name).json()["result"]
            self.assertTrue(json.loads(result["content"][0]["text"])["success"])
        orion.return_value.create.assert_not_called()
        result = self.call(self.token(role="operator")).json()["result"]
        self.assertEqual(json.loads(result["content"][0]["text"])["status"], "APPLIED")
        orion.return_value.create.assert_called_once()

    @patch("mcp_server.Orion")
    def test_invalid_abac_claims(self, orion):
        for claim in ("allowed_junctions", "max_extend_seconds"):
            self.assertEqual(self.call(self.token(role="operator", omit=claim)).status_code, 401)
        for claim, values in {
            "allowed_junctions": [None, "J1", [True], ["*"], [" J1"], ["J1", "J1"], [["J1"]]],
            "max_extend_seconds": [None, True, 10.5, "15", 4, 16]
        }.items():
            for value in values:
                with self.subTest(claim=claim, value=value):
                    token = self.token(role="operator", **{claim: value})
                    self.assertEqual(self.call(token).status_code, 401)
        self.assertEqual(self.call(self.token(max_extend_seconds=15)).status_code, 401)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_signature_covers_attributes(self, orion):
        original = self.token(role="operator", max_extend_seconds=10)
        changed = self.token(role="operator", max_extend_seconds=15)
        tampered = changed.rsplit(".", 1)[0] + "." + original.rsplit(".", 1)[1]
        self.assertEqual(self.call(tampered).status_code, 401)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_denied_junctions(self, orion):
        for tool in ("get_traffic_status", "get_traffic_light_status", "extend_green_time"):
            for scope in ([], ["J2"]):
                result = self.call(self.token(role="operator", allowed_junctions=scope), tool)
                self.assertEqual(result.json()["error"]["code"], -32004)
        result = self.call(self.token(), "get_traffic_status", {"junction_id": "J2"})
        self.assertEqual(result.json()["error"]["code"], -32602)
        result = self.call(self.token(allowed_junctions=[]), "get_traffic_status", {})
        self.assertEqual(result.json()["error"]["code"], -32004)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_restricted_operator_block(self, orion):
        token = self.token(role="operator", max_extend_seconds=10)
        for seconds, error in ((15, -32004), (4, -32602), (True, -32602), (10.0, -32602),
                               ("10", -32602), (None, -32602)):
            with self.subTest(seconds=seconds):
                args = control_args(extra_seconds=seconds)
                self.assertEqual(self.call(token, args=args).json()["error"]["code"], error)
        args = control_args(extra_seconds=15, max_extend_seconds=15)
        self.assertEqual(self.call(token, args=args).json()["error"]["code"], -32602)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_tool_contracts_reject_before_orion(self, orion):
        token = self.token(role="operator")
        invalid_calls = [
            {}, {"name": ""}, {"name": "unknown"}, {"name": ["get_traffic_status"]},
            {"name": "x" * 300}, {"name": "extend_green_time"},
            {"name": "get_traffic_status", "unexpected": True},
            {"name": "extend_green_time", "arguments": {"extra_seconds": 10}},
            {"name": "extend_green_time", "arguments": {"junction_id": "J1"}},
        ]
        for name in ("get_traffic_status", "get_traffic_light_status", "extend_green_time"):
            base = control_args() if name == "extend_green_time" else {}
            base.pop("junction_id", None)
            for arguments in (None, [], "{}", {"junction_id": "J1", **base, "extra": 1},
                              *({"junction_id": j, **base} for j in (None, 1, "J2", "J1 ", "j1", "x" * 1000))):
                invalid_calls.append({"name": name, "arguments": arguments})
        for seconds in (-1, 16, 1000000, 10.5, False, [], {}):
            invalid_calls.append({"name": "extend_green_time",
                                  "arguments": control_args(extra_seconds=seconds)})
        for i, params in enumerate(invalid_calls):
            with self.subTest(case=i):
                response = self.post(token, json={"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params})
                self.assertEqual(response.json()["error"]["code"], -32602)
                self.assertEqual(response.json()["id"], i)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_post_rejects_invalid_json_and_envelopes(self, orion):
        token = self.token(role="operator")
        for body in (b'', b'{', b'\xff', b'{"v":NaN}', b'{"id":1,"id":2}'):
            with self.subTest(body=body):
                response = self.post(token, data=body)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["error"]["code"], -32700)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        for bad in ([], [call], 1, {}, {**call, "jsonrpc": "1.0"}, {**call, "id": True},
                    {**call, "id": None}, {**call, "method": []}, {**call, "params": []},
                    {**call, "result": {}}, {"jsonrpc": "2.0", "method": "tools/call"}):
            with self.subTest(envelope=bad):
                response = self.post(token, json=bad)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["error"]["code"], -32600)
        for media in ("text/plain", "application/json-invalid"):
            self.assertEqual(self.post(token, headers={"Content-Type": media}, json=call).status_code, 415)
        self.assertEqual(self.post(None, data=b'{').status_code, 401)
        self.assertIn("result", self.post(token, json=call, headers={
            "Content-Type": "Application/JSON; charset=UTF-8"}).json())
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_body_limit_including_chunked(self, orion):
        token = self.token(role="operator")
        body = json.dumps({"jsonrpc": "2.0", "method": "tools/call", "id": 1, "params": {
            "name": "extend_green_time", "arguments": control_args()}}).encode()
        padded = body.ljust(MAX_BODY_BYTES + 1)
        self.assertEqual(self.post(token, data=padded).status_code, 413)
        response = self.post(token, data=iter((padded[:40000], padded[40000:])))
        self.assertNotIn("Content-Length", response.request.headers)
        self.assertEqual(response.status_code, 413)
        at_limit = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'.ljust(MAX_BODY_BYTES)
        self.assertIn("result", self.post(token, data=iter((at_limit[:4096], at_limit[4096:]))).json())
        orion.assert_not_called()

    def test_discovery_and_initialized_notification(self):
        token = self.token()
        init = self.post(token, json={"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
        self.assertIn("serverInfo", init.json()["result"])
        notice = self.post(token, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(notice.status_code, 202)
        listed = self.post(token, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()["result"]
        schemas = {t["name"]: t["inputSchema"] for t in listed["tools"]}
        self.assertEqual(set(schemas), {"get_traffic_status", "get_traffic_light_status", "extend_green_time"})
        for schema in schemas.values():
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual(schema["properties"]["junction_id"]["const"], "J1")
        self.assertEqual(set(schemas["extend_green_time"]["required"]), {"junction_id", "extra_seconds", "nonce", "timestamp"})
        properties = schemas["extend_green_time"]["properties"]
        self.assertEqual(properties["nonce"]["type"], "string")
        self.assertEqual(properties["timestamp"]["type"], "integer")
        seconds = schemas["extend_green_time"]["properties"]["extra_seconds"]
        self.assertEqual((seconds["type"], seconds["minimum"], seconds["maximum"]), ("integer", 5, 15))

    @patch("mcp_server.Orion")
    def test_valid_arguments_at_boundaries_and_default(self, orion):
        state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "runId": "test", "simulationStatus": "RUNNING"}
        for name in ("get_traffic_status", "get_traffic_light_status"):
            orion.return_value.get.return_value = state
            result = self.post(self.token(), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "_meta": {"progressToken": 1}}})
            self.assertIn("result", result.json())
        orion.return_value.create.assert_not_called()
        for amount in (5, 15):
            orion.return_value.get.side_effect = [state, {"commandStatus": "APPLIED"}]
            result = self.call(self.token(role="operator"), args=control_args(extra_seconds=amount))
            self.assertIn("result", result.json())
            self.assertEqual(orion.return_value.create.call_args.args[0]["extraSeconds"]["value"], amount)
        self.assertEqual(orion.return_value.create.call_count, 2)


    @patch("mcp_server.Orion")
    def test_operator_at_signed_limit(self, orion):
        state = {"updatedAt": datetime.now(timezone.utc).isoformat(), "simulationStatus": "RUNNING", "runId": "test"}
        for limit in (10, 15):
            with self.subTest(limit=limit):
                orion.return_value.get.side_effect = [state, {"commandStatus": "REJECTED"}]
                response = self.call(self.token(role="operator", max_extend_seconds=limit),
                                     args=control_args(extra_seconds=limit))
                # Policy allowed the call; the simulated bridge declined execution.
                result = json.loads(response.json()["result"]["content"][0]["text"])
                self.assertEqual(result["status"], "REJECTED")
                command = orion.return_value.create.call_args.args[0]
                self.assertEqual(command["extraSeconds"]["value"], limit)
        self.assertEqual(orion.return_value.create.call_count, 2)


class ReplayStoreTests(unittest.TestCase):
    def test_freshness_boundaries_and_retention_cleanup(self):
        clock = Mock(return_value=1000.5)
        for timestamp in (880, 1000, 1005):
            check_timestamp(timestamp, clock())
        for timestamp in (879, 1006):
            with self.assertRaises(MCPError):
                check_timestamp(timestamp, clock())
        with TemporaryDirectory() as directory:
            store = ReplayStore(Path(directory) / "db", clock=clock, max_entries=1)
            nonce = str(uuid4())
            store.register(ISSUER, "test", nonce, 1005, "first")
            clock.return_value = 1300.49
            with self.assertRaises(MCPError) as duplicate:
                store.register(ISSUER, "test", nonce, 1300, "second")
            self.assertEqual(duplicate.exception.data["commandId"], "first")
            clock.return_value = 1300.5
            with self.assertRaises(MCPError) as stale:
                store.register(ISSUER, "test", nonce, 1005, "second")
            self.assertEqual(stale.exception.code, -32602)
            store.register(ISSUER, "test", str(uuid4()), 1300, "new")

    def test_sqlite_full_rolls_back_registration(self):
        with TemporaryDirectory() as directory:
            store = ReplayStore(Path(directory) / "db")
            args = control_args()
            with patch("replay.MAX_DB_BYTES", 8192), self.assertRaises(MCPError) as full:
                store.register(ISSUER, "test", args["nonce"], args["timestamp"], "first")
            self.assertEqual(full.exception.code, REPLAY_STORE_CODE)
            store.register(ISSUER, "test", args["nonce"], args["timestamp"], "second")


class RateLimiterTests(unittest.TestCase):
    def test_default_reads_and_exact_sliding_boundary(self):
        clock = Mock(return_value=0.)
        limiter = RateLimiter(clock=clock)
        for instant in range(60):
            clock.return_value = float(instant)
            limiter.admit("issuer", "same", control=False)
        with self.assertRaises(MCPError) as denied:
            limiter.admit("issuer", "same", control=False)
        self.assertEqual(denied.exception.data["retryAfterSeconds"], 1)
        clock.return_value = 60.
        limiter.admit("issuer", "same", control=False)
        with self.assertRaises(MCPError):
            limiter.admit("issuer", "same", control=False)

    def test_control_quota_denial_is_atomic_across_both_windows(self):
        clock = Mock(return_value=0.)
        limiter = RateLimiter(clock=clock, control_limit=2, junction_limit=3)

        def admit(subject):
            limiter.admit("issuer", subject, control=True)

        admit("alice")
        clock.return_value = 10.
        admit("alice")
        with self.assertRaises(MCPError) as personal:
            admit("alice")
        self.assertEqual(personal.exception.data["reason"], "control_per_identity")
        clock.return_value = 20.
        admit("bob")
        with self.assertRaises(MCPError) as shared:
            admit("bob")
        self.assertEqual(shared.exception.data, {"reason": "control_j1", "retryAfterSeconds": 40})
        clock.return_value = 60.
        admit("bob")
        with self.assertRaises(MCPError) as both:
            admit("bob")
        self.assertEqual(both.exception.data["retryAfterSeconds"], 20)

    def test_bounded_state_preserves_live_identities_and_reclaims_expired_entries(self):
        clock = Mock(return_value=0.)
        limiter = RateLimiter(clock=clock, max_events=2, read_limit=1, junction_limit=1, control_limit=1)
        limiter.admit("issuer-a", "same", control=False)
        clock.return_value = 1.
        limiter.admit("issuer-b", "same", control=False)
        with self.assertRaises(MCPError) as full:
            limiter.admit("issuer-a", "new", control=False)
        self.assertEqual(full.exception.data, {"reason": "limiter_capacity", "retryAfterSeconds": 59})
        clock.return_value = 60.
        limiter.admit("issuer-a", "new", control=False)
        with self.assertRaises(MCPError):
            limiter.admit("issuer-b", "same", control=False)
        clock.return_value = 121.
        limiter.admit("issuer-a", "fresh", control=False)
        self.assertEqual(len(limiter._personal), 1)

    def test_concurrent_personal_quota(self):
        limiter = RateLimiter(clock=lambda: 0.)
        barrier = threading.Barrier(10)

        def submit(_):
            barrier.wait(timeout=5)
            try:
                limiter.admit("issuer", "operator", control=True)
            except MCPError as exc:
                self.assertEqual(exc.data["reason"], "control_per_identity")
                return False
            return True

        with ThreadPoolExecutor(max_workers=10) as pool:
            self.assertEqual(sum(pool.map(submit, range(10))), 3)

    def test_server_configuration_validation(self):
        with patch.dict(os.environ, MCP_RATE_READ_LIMIT="2", MCP_RATE_CONTROL_LIMIT="1",
                        MCP_RATE_JUNCTION_LIMIT="4", MCP_RATE_WINDOW_SECONDS="9"):
            limiter = RateLimiter.from_env()
            self.assertEqual((limiter.read_limit, limiter.control_limit, limiter.junction_limit, limiter.window),
                             (2, 1, 4, 9))
            for variable, value in (("MCP_RATE_READ_LIMIT", "0"), ("MCP_RATE_CONTROL_LIMIT", "-1"),
                                    ("MCP_RATE_JUNCTION_LIMIT", "20000"), ("MCP_RATE_WINDOW_SECONDS", "1.5"),
                                    ("MCP_RATE_WINDOW_SECONDS", "90000"), ("MCP_RATE_READ_LIMIT", "")):
                with self.subTest(variable=variable, value=value), patch.dict(os.environ, {variable: value}):
                    with self.assertRaises(ValueError):
                        RateLimiter.from_env()
