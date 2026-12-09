"""NGSI-v2 client for the authenticated loopback proxy."""
from __future__ import annotations
import os
from pathlib import Path
from urllib.parse import quote, urlsplit
import requests

ORION_URL = "https://127.0.0.1:8443"
PKI = Path(__file__).resolve().parent / "secrets" / "mtls"
TRAFFIC_ID = "urn:ngsi-ld:TrafficFlowObserved:J1"
COMMAND_TYPE = "TrafficLightCommand"


def attr(value):
    if isinstance(value, bool):
        attr_type = "Boolean"
    elif isinstance(value, (int, float)):
        attr_type = "Number"
    else:
        attr_type = "Text"
    return {"type": attr_type, "value": value}


def values(entity: dict) -> dict:
    """Chuyen NGSI v2 format (attribute.type/value) -> dict de doc."""
    return {k: v.get("value") if isinstance(v, dict) and "value" in v else v
            for k, v in entity.items()}


class Orion:
    def __init__(self, url: str | None = None, *, service: str = "gateway"):
        self.base = (url or os.environ.get("ORION_URL", ORION_URL)).rstrip("/")
        parsed = urlsplit(self.base)
        if (parsed.scheme != "https" or parsed.hostname not in {"127.0.0.1", "localhost"}
                or parsed.username is not None or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("Orion requires a loopback HTTPS origin")
        if service not in {"gateway", "bridge"}:
            raise ValueError("Unknown Orion service identity")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.max_redirects = 0
        self.session.verify = str(PKI / "ca.pem")
        self.session.cert = (str(PKI / service / "cert.pem"), str(PKI / service / "key.pem"))

    def version(self):
        response = self.session.get(self.base + "/version", timeout=3)
        response.raise_for_status()
        return response.json()

    def entity_path(self, entity_id: str):
        return f"{self.base}/v2/entities/{quote(entity_id, safe='')}"

    def get(self, entity_id: str):
        response = self.session.get(self.entity_path(entity_id), timeout=3)
        response.raise_for_status()
        return response.json()

    def create(self, entity: dict):
        response = self.session.post(f"{self.base}/v2/entities", json=entity, timeout=3)
        response.raise_for_status()

    def patch(self, entity_id: str, attrs: dict):
        response = self.session.patch(self.entity_path(entity_id) + "/attrs", json=attrs, timeout=3)
        response.raise_for_status()

    def upsert_traffic(self, payload: dict):
        """Tao TrafficFlowObserved khi chua co, cap nhat neu da ton tai."""
        entity = {"id": TRAFFIC_ID, "type": "TrafficFlowObserved", **{k: attr(v) for k,v in payload.items()}}
        response = self.session.post(f"{self.base}/v2/entities", json=entity, timeout=3)
        if response.status_code == 201:
            return
        if response.status_code != 422:
            response.raise_for_status()
        # Dung POST /attrs (update OR append), vi lan chay cu thieu cac attributes moi.
        # PATCH /attrs chi cho phep cap nhat attributes da ton tai (Orion NGSI-v2).
        appended = self.session.post(self.entity_path(TRAFFIC_ID) + "/attrs",
                                     json={k: attr(v) for k,v in payload.items()}, timeout=3)
        appended.raise_for_status()

    def pending(self, run_id: str):
        # chi xu ly cac lenh thuoc lan mo phong dang chay
        response = self.session.get(f"{self.base}/v2/entities", params={
            "type": COMMAND_TYPE,
            "q": f"commandStatus==PENDING;runId=={run_id}",
            "limit": 50,
        }, timeout=3)
        response.raise_for_status()
        return response.json()
