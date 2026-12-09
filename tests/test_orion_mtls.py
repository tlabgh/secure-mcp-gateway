"""Opt in with TEST_ORION_MTLS=1 to check the deployed local proxy and broker."""
import os
from pathlib import Path
import secrets
import socket
import tempfile
import time
import unittest
import uuid

import jwt
import requests

from fiware_api import COMMAND_TYPE, ORION_URL, PKI, Orion
from security import AUDIENCE, ISSUER
from setup_mtls import issue_certificates


class OrionConfigurationTests(unittest.TestCase):
    def test_reject_insecure_or_remote_endpoint(self):
        for url in ("http://127.0.0.1:1026", "https://example.invalid"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                Orion(url)


@unittest.skipUnless(os.environ.get("TEST_ORION_MTLS") == "1", "requires local mTLS deployment")
class OrionTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.foreign = Path(temporary.name) / "foreign"
        issue_certificates(cls.foreign)

    def test_orion_port_closed(self):
        with self.assertRaises(ConnectionRefusedError):
            with socket.create_connection(("127.0.0.1", 1026), timeout=3):
                pass

    def test_service_certificates(self):
        for service in ("gateway", "bridge"):
            with self.subTest(service=service):
                self.assertIn("version", Orion(service=service).version()["orion"])

    def test_untrusted_server_rejected(self):
        client = Orion()
        client.session.verify = str(self.foreign / "ca.pem")
        with self.assertRaisesRegex(requests.exceptions.SSLError, "CERTIFICATE_VERIFY_FAILED"):
            client.version()

    def test_unauthorized_commands_absent(self):
        # Even the correct service CN from a different CA must be rejected.
        foreign_cert = tuple(str(self.foreign / "gateway" / f) for f in ("cert.pem", "key.pem"))
        token = jwt.encode({"sub": "test", "role": "operator", "iss": ISSUER, "aud": AUDIENCE,
                            "allowed_junctions": ["J1"], "max_extend_seconds": 15,
                            "exp": int(time.time()) + 60}, secrets.token_urlsafe(48), algorithm="HS256")
        reader = Orion()
        with requests.Session() as session:
            session.trust_env = False
            session.verify = str(PKI / "ca.pem")
            for case, cert, headers in (("no certificate", None, {}),
                                        ("foreign CA", foreign_cert, {}),
                                        ("JWT only", None, {"Authorization": f"Bearer {token}"})):
                with self.subTest(case=case):
                    entity = {"id": f"urn:ngsi-ld:TrafficLightCommand:{uuid.uuid4()}", "type": COMMAND_TYPE}
                    response = session.post(ORION_URL + "/v2/entities", json=entity, cert=cert,
                                            headers=headers, timeout=3, allow_redirects=False)
                    self.assertIn(response.status_code, (400, 403))
                    with self.assertRaises(requests.HTTPError) as missing:
                        reader.get(entity["id"])
                    self.assertEqual(missing.exception.response.status_code, 404)
