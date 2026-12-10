"""Browser contract, session isolation and single-dispatch behavior at the MCP boundary."""
import secrets
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import jwt
from fastapi.testclient import TestClient

import web_dashboard as web


class GatewayResultTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_command_hides_unmeasured_orion_seconds(self):
        data = {"status": "REJECTED", "success": False, "beforeRemainingSeconds": -1,
                "afterRemainingSeconds": -1, "executedAtSimSecond": -1}
        with patch.object(web, "Client") as sdk:
            client = sdk.return_value.__aenter__.return_value
            client.call_tool = AsyncMock(return_value=SimpleNamespace(is_error=False, structured_content=data))
            result = await web.gateway_call("test-fixture", web.CONTROL, {})
        self.assertEqual((result["decision"], result["outcome"]), ("ALLOW", "REJECTED"))
        for name in ("beforeRemainingSeconds", "afterRemainingSeconds", "executedAtSimSecond"):
            self.assertNotIn(name, result)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.app = web.create_app()
        self.client = self.enterContext(TestClient(self.app, base_url=web.ORIGIN))
        self.call = self.enterContext(patch.object(web, "gateway_call", new_callable=AsyncMock))
        self.call.return_value = {"decision": "ALLOW", "layer": "Gateway"}
        self.token = jwt.encode({"exp": int(time.time()) + 300, "role": "operator",
                                 "max_extend_seconds": 10}, secrets.token_urlsafe(48), algorithm="HS256")
        self.csrf = "login"

    def post(self, path, body, **headers):
        return self.client.post("/api/" + path, json=body, headers={
            "Origin": web.ORIGIN, "X-Web-CSRF": self.csrf, **headers})

    def login(self):
        reply = self.post("login", {"token": self.token})
        self.assertEqual(reply.status_code, 200)
        self.csrf = reply.json()["csrf"]
        return reply

    def test_session_and_server_only_token(self):
        reply = self.login()
        self.call.assert_awaited_once_with(self.token, "tools/list")
        self.assertEqual(reply.json()["profile"], "Operator · 10 s")
        for option in ("HttpOnly", "SameSite=strict", "Path=/api"):
            self.assertIn(option, reply.headers["set-cookie"])
        self.assertNotIn(self.token, reply.text + reply.headers["set-cookie"])
        sid = self.client.cookies.get(web.COOKIE)
        self.assertEqual(self.client.get("/api/session").json()["history"][0]["tool"], "tools/list")
        self.assertEqual(self.post("logout", {}).status_code, 200)
        reply = self.client.get("/api/session", headers={"Cookie": f"{web.COOKIE}={sid}"})
        self.assertEqual(reply.json(), {"profile": None})

    def test_invalid_credentials_and_web_guards(self):
        self.assertEqual(self.client.get("/", headers={"Host":"untrusted.invalid"}).status_code, 421)
        self.assertIn("frame-ancestors 'none'", self.client.get("/").headers["content-security-policy"])
        self.assertEqual(self.post("login", {"token": self.token}, Origin="http://localhost").status_code, 403)
        self.assertEqual(self.post("login", {"token": self.token,"role":"operator"}).status_code, 400)
        self.assertEqual(self.post("login", {"token":"x"*9000}).status_code, 413)
        self.assertEqual(self.post("control", {"mode":"new"}).status_code, 401)
        self.call.assert_not_awaited()
        self.call.return_value = {"decision":"BLOCK","layer":"Authentication","code":401}
        reply = self.post("login", {"token": self.token})
        self.assertEqual(reply.status_code, 401)
        self.assertNotIn(web.COOKIE, self.client.cookies)

    def test_session_cap_expiry_and_csrf(self):
        with patch.object(web, "MAX_SESSIONS", 1):
            self.login()
            with TestClient(self.app, base_url=web.ORIGIN) as other:
                full = other.post("/api/login", json={"token":self.token}, headers={
                    "Origin": web.ORIGIN, "X-Web-CSRF":"login"})
                self.assertEqual(full.status_code, 503)
                self.assertEqual(other.get("/api/session").json(), {"profile":None})
            self.call.reset_mock()
            self.assertEqual(self.post("control", {"mode":"new"}, **{"X-Web-CSRF":"wrong"}).status_code, 403)
            self.assertEqual(self.client.post("/api/logout").status_code, 403)
            with patch.object(web.time, "time", return_value=time.time()+1000):
                self.assertIsNone(self.client.get("/api/session").json()["profile"])
            self.call.assert_not_awaited()

    def test_refresh_records_only_session_requests(self):
        self.login()
        self.call.side_effect = [{"decision":"ALLOW","layer":"Tool","data":{"vehicleCount":7}},
                                 {"decision":"ALLOW","layer":"Tool","data":{"phaseIndex":1}}]
        reply = self.post("refresh", {}).json()
        self.assertEqual(reply["traffic"]["data"]["vehicleCount"], 7)
        self.assertEqual([r["tool"] for r in reply["history"]], [web.LIGHT,web.TRAFFIC,"tools/list"])
        self.assertNotIn("data",reply["history"][0])

    def test_control_replay_is_explicit_and_preserves_action(self):
        self.login()
        self.assertEqual(self.post("control", {"mode":"replay"}).status_code, 409)
        self.call.reset_mock()
        self.call.return_value = {"decision":"ALLOW","layer":"Tool","outcome":"APPLIED"}
        reply = self.post("control", {"mode":"new","extra_seconds":10}).json()
        self.assertTrue(reply["replayReady"])
        original = self.call.await_args.args[2].copy()
        self.assertEqual(self.call.await_count, 1)
        self.assertEqual(self.post("control", {"mode":"replay","extra_seconds":5}).status_code, 409)
        self.call.return_value = {"decision":"BLOCK","layer":"Replay Protection","code":-32007}
        replay = self.post("control", {"mode":"replay"}).json()
        self.assertEqual(original,self.call.await_args.args[2])
        self.assertEqual(replay["result"]["code"],-32007)
        self.assertTrue(replay["history"][0]["replay"])

    def test_validation_preserves_input_and_uncertainty_never_retries(self):
        self.login()
        self.call.reset_mock()
        self.call.return_value = {"decision":"UNKNOWN","layer":"Kết nối","outcome":"UNKNOWN"}
        for raw in ("10", None, True, 16, 10.0):
            reply=self.post("control",{"mode":"new","extra_seconds":raw}).json()
            received = self.call.await_args.args[2]["extra_seconds"]
            self.assertEqual((type(received), received), (type(raw), raw))
            self.assertFalse(reply["replayReady"])
        self.post("control",{"mode":"new"})
        self.assertNotIn("extra_seconds",self.call.await_args.args[2])
        self.assertEqual(self.call.await_count,6)
        self.assertEqual(self.post("control",{"mode":"replay"}).status_code,409)
