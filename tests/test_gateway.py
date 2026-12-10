"""Loopback HTTP tests with an instrumented Orion boundary (no Docker required)."""
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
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
from unittest.mock import patch
from uuid import UUID

import jwt
import requests
import uvicorn
from audit import AuditLog
from mcp_server import create_app
from security import AUDIENCE, ISSUER
from validation import MAX_BODY_BYTES


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = secrets.token_urlsafe(48)
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.audit = AuditLog(Path(directory.name) / "gateway.jsonl")
        with patch.dict(os.environ, MCP_JWT_SECRET=cls.key):
            app = create_app(audit_log=cls.audit)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        server = uvicorn.Server(uvicorn.Config(app, log_level="critical", proxy_headers=False))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()

        def stop():
            server.should_exit = True
            worker.join(timeout=5)
            sock.close()

        cls.addClassCleanup(stop)
        deadline = time.monotonic() + 5
        while not server.started:
            if not worker.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError("Gateway did not start")
            time.sleep(.02)

    def token(self, key=None, alg="HS256", omit=None, **changes):
        claims = {"sub": "demo", "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300,
                  "role": "viewer", "allowed_junctions": ["J1"],
                  "max_extend_seconds": 15 if changes.get("role") == "operator" else 0, **changes}
        if omit:
            del claims[omit]
        return jwt.encode(claims, key or self.key, algorithm=alg)

    def post(self, token, **kwargs):
        headers = {"Host": "127.0.0.1:8000", "Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json", **kwargs.pop("headers", {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return requests.post(self.url, timeout=5, headers=headers, **kwargs)

    def call(self, token=None, name="extend_green_time", args=None, **headers):
        if args is None:
            args = {"junction_id": "J1"}
            if name == "extend_green_time":
                args["extra_seconds"] = 10
        return self.post(token, headers=headers, json={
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
                             ("abac", "ALLOW", entity["id"]))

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
                                 ["authentication", "http_validation", "rbac", "arguments_validation", "abac", "tool"])
                self.assertEqual([r["decision"] for r in rows[:-1]], ["ALLOW"] * 5)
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
        with patch("audit.os.fsync", side_effect=OSError("disk unavailable")), self.assertLogs("audit", "ERROR"):
            response = self.call(self.token(role="operator"))
        self.assertEqual(response.json()["error"]["code"], -32005)
        self.assertEqual(self.events(response)[-1]["decision"], "BLOCK")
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
        response = self.call(self.token(role="operator"))
        result = json.loads(response.json()["result"]["content"][0]["text"])
        self.assertEqual((result["status"], self.events(response)[-1]["outcome"]), ("UNKNOWN", "UNKNOWN"))
        self.assertEqual(result["commandId"], orion.return_value.create.call_args.args[0]["id"])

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
                args = {"junction_id": "J1", "extra_seconds": seconds}
                self.assertEqual(self.call(token, args=args).json()["error"]["code"], error)
        args = {"junction_id": "J1", "extra_seconds": 15, "max_extend_seconds": 15}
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
            base = {"extra_seconds": 10} if name == "extend_green_time" else {}
            for arguments in (None, [], "{}", {"junction_id": "J1", **base, "extra": 1},
                              *({"junction_id": j, **base} for j in (None, 1, "J2", "J1 ", "j1", "x" * 1000))):
                invalid_calls.append({"name": name, "arguments": arguments})
        for seconds in (-1, 16, 1000000, 10.5, False, [], {}):
            invalid_calls.append({"name": "extend_green_time",
                                  "arguments": {"junction_id": "J1", "extra_seconds": seconds}})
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
            "name": "extend_green_time", "arguments": {"junction_id": "J1", "extra_seconds": 10}}}).encode()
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
        self.assertEqual(set(schemas["extend_green_time"]["required"]), {"junction_id", "extra_seconds"})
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
            result = self.call(self.token(role="operator"), args={"junction_id": "J1", "extra_seconds": amount})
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
                                     args={"junction_id": "J1", "extra_seconds": limit})
                # Policy allowed the call; the simulated bridge declined execution.
                result = json.loads(response.json()["result"]["content"][0]["text"])
                self.assertEqual(result["status"], "REJECTED")
                command = orion.return_value.create.call_args.args[0]
                self.assertEqual(command["extraSeconds"]["value"], limit)
        self.assertEqual(orion.return_value.create.call_count, 2)
