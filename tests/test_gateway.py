"""Loopback HTTP tests with an instrumented Orion boundary (no Docker required)."""
from datetime import datetime, timezone
import json
import os
import secrets
import socket
import threading
import time
import unittest
from unittest.mock import patch

import jwt
import requests
import uvicorn
from mcp_server import create_app
from security import AUDIENCE, ISSUER


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = secrets.token_urlsafe(48)
        with patch.dict(os.environ, MCP_JWT_SECRET=cls.key):
            app = create_app()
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

    def call(self, token=None, name="extend_green_time", args=None, **headers):
        if args is None:
            args = {"junction_id": "J1"}
            if name == "extend_green_time":
                args["extra_seconds"] = 10
        headers = {"Host": "127.0.0.1:8000", "Accept": "application/json, text/event-stream", **headers}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return requests.post(self.url, timeout=5, headers=headers, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})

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
        self.assertEqual(result.json()["error"]["code"], -32004)
        result = self.call(self.token(allowed_junctions=[]), "get_traffic_status", {})
        self.assertEqual(result.json()["error"]["code"], -32004)
        orion.assert_not_called()

    @patch("mcp_server.Orion")
    def test_restricted_operator_block(self, orion):
        token = self.token(role="operator", max_extend_seconds=10)
        for seconds in (15, 4, True, 10.0, "10", None):
            with self.subTest(seconds=seconds):
                args = {"junction_id": "J1", "extra_seconds": seconds}
                self.assertEqual(self.call(token, args=args).json()["error"]["code"], -32004)
        args = {"junction_id": "J1", "extra_seconds": 15, "max_extend_seconds": 15}
        self.assertEqual(self.call(token, args=args).json()["error"]["code"], -32004)
        orion.assert_not_called()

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
