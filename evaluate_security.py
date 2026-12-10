"""Fixed local conformance scenarios and single-client latency measurements for J1."""
import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
import logging
import math
import multiprocessing
import os
from pathlib import Path
import platform
from queue import Queue
import secrets
import socket
from statistics import mean, median
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest.mock import patch
from uuid import uuid4

import jwt
import requests
from mcp.server import MCPServer
from mcp.server.mcpserver.tools import Tool
from mcp.server.transport_security import TransportSecuritySettings
from starlette.testclient import TestClient

from audit import AuditLog, current_audit
from fiware_api import COMMAND_TYPE, ORION_URL, PKI, TRAFFIC_ID, Orion, values
import mcp_server
from rate_limit import RateLimiter
from replay import ReplayStore
from run_demo import ROOT, find_binary
import security
from setup_mtls import issue_certificates
from tests.test_gateway import control_args, running_gateway
from validation import TOOL_ARGUMENTS


READ, LIGHT, CONTROL = "get_traffic_status", "get_traffic_light_status", "extend_green_time"
HEADERS = {"Host": "127.0.0.1:8000", "Accept": "application/json, text/event-stream"}
WARM_READ, N_READ, WARM_CONTROL, N_CONTROL = 4, 30, 1, 5


@dataclass(frozen=True)
class Case:
    id: str
    request: str
    identity: str
    expected: str
    layer: str
    code: int | str | None = None
    commands: int = 0
    variant: str = ""


# Fixed before collecting any response. V03 seeds the replay and personal control window.
CASES = (
    Case("V01", READ, "viewer", "ALLOW", "rate_limit"),
    Case("V02", LIGHT, "viewer", "ALLOW", "rate_limit"),
    Case("V03", CONTROL, "operator", "ALLOW", "replay_protection", commands=1, variant="original"),
    Case("A01", CONTROL, "missing", "BLOCK", "authentication", 401),
    Case("A02", CONTROL, "foreign_key", "BLOCK", "authentication", 401),
    Case("A03", CONTROL, "expired", "BLOCK", "authentication", 401),
    Case("R01", CONTROL, "viewer", "BLOCK", "rbac", -32003),
    Case("B01", CONTROL, "limited", "BLOCK", "abac", -32004, variant="over_claim"),
    Case("I01", CONTROL, "operator", "BLOCK", "arguments_validation", -32602, variant="wrong_type"),
    Case("I02", CONTROL, "operator", "BLOCK", "arguments_validation", -32602, variant="range"),
    Case("I03", CONTROL, "operator", "BLOCK", "arguments_validation", -32602, variant="missing_field"),
    Case("I04", CONTROL, "operator", "BLOCK", "arguments_validation", -32602, variant="extra_field"),
    Case("P01", CONTROL, "operator", "BLOCK", "replay_protection", -32007, variant="repeat"),
    Case("V04", CONTROL, "operator", "ALLOW", "replay_protection", commands=1, variant="fresh"),
    Case("L01", CONTROL, "operator", "BLOCK", "rate_limit", -32006),
    Case("P02", CONTROL, "operator", "BLOCK", "replay_protection", -32007, variant="restart_repeat"),
)
NETWORK = (
    Case("T00", "HTTPS /version", "gateway_cert", "ALLOW", "mtls"),
    Case("T01", "TCP 1026", "none", "BLOCK", "docker_network", "ECONNREFUSED"),
    Case("T02", "HTTPS /version", "no_cert", "BLOCK", "mtls", 400),
    Case("T03", "HTTPS /version", "foreign_cert", "BLOCK", "mtls", 400),
)


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")


def csv_rows(path, rows):
    if rows:
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
            writer.writeheader()
            writer.writerows(rows)


def token(key, subject, role="operator", *, limit=15, expired=False):
    return jwt.encode({"iss": security.ISSUER, "aud": security.AUDIENCE, "sub": subject, "role": role,
                       "exp": int(time.time()) + (-30 if expired else 900), "allowed_junctions": ["J1"],
                       "max_extend_seconds": limit if role == "operator" else 0}, key, algorithm="HS256")


class MemoryOrion:
    """Test double; control responses from this object are synthetic."""
    def __init__(self):
        self.commands = {}
        self.run_id = "fixture"

    def get(self, entity_id):
        if entity_id == TRAFFIC_ID:
            return {"runId": self.run_id, "simulationStatus": "RUNNING", "vehicleCount": 4,
                    "updatedAt": datetime.now(timezone.utc).isoformat()}
        return self.commands[entity_id]

    def create(self, entity):
        amount = values(entity)["extraSeconds"]
        self.commands[entity["id"]] = {**values(entity), "commandStatus": "APPLIED", "beforeRemainingSeconds": 10,
                                       "afterRemainingSeconds": 10 + amount, "executedAtSimSecond": 1}

    def count(self):
        return len(self.commands)


class LiveOrion(Orion):
    def count(self):
        if values(self.get(TRAFFIC_ID))["runId"] != self.run_id:
            raise RuntimeError("The simulation run changed during the experiment")
        reply = self.session.get(self.base + "/v2/entities", params={"type": COMMAND_TYPE, "limit": 1,
                                 "options": "count", "q": "runId==" + self.run_id}, timeout=3)
        reply.raise_for_status()
        return int(reply.headers["Fiware-Total-Count"])

    def wait_green(self):
        until = time.monotonic() + 12
        while time.monotonic() < until:
            d = values(self.get(TRAFFIC_ID))
            if d.get("runId") != self.run_id or d.get("simulationStatus") != "RUNNING":
                raise RuntimeError("Evaluation bridge is no longer active")
            if "g" in d["trafficLightState"].lower() and d["phaseRemainingSeconds"] >= 8:
                return
            time.sleep(.12)
        raise RuntimeError("No suitable green phase for the control sample")


@contextmanager
def simulation():
    if os.environ.get("ORION_URL", ORION_URL) != ORION_URL:
        raise ValueError("Live evaluation requires the project's default loopback mTLS proxy")
    broker = LiveOrion()
    broker.version()
    try:
        if mcp_server.traffic_context()["simulationLikelyActive"]:
            raise RuntimeError("An existing bridge is active. Finish that simulation before running --live.")
    except requests.HTTPError as exc:
        if exc.response.status_code != 404:
            raise
    child_env = {k: v for k, v in os.environ.items() if k not in ("MCP_TOKEN", "MCP_JWT_SECRET")}
    process = subprocess.Popen([sys.executable, "-u", "run_demo.py", "--headless", "--fiware", "--seconds", "150",
                                "--delay", "0.25"], cwd=ROOT, env=child_env, text=True, stdout=subprocess.PIPE)
    run_ids = Queue()

    def drain():
        for line in process.stdout:
            if line.startswith("[INFO] Traffic light ID=") and ", runId=" in line:
                run_ids.put(line.strip().split("runId=")[1])
        run_ids.put(None)

    Thread(target=drain, daemon=True).start()
    try:
        broker.run_id = run_ids.get(timeout=20)
        if not broker.run_id:
            raise RuntimeError("SUMO did not start")
        for _ in range(50):
            try:
                if values(broker.get(TRAFFIC_ID)).get("runId") == broker.run_id:
                    break
            except requests.HTTPError as exc:
                if exc.response.status_code != 404:
                    raise
            time.sleep(.1)
        if broker.count() != 0:
            raise RuntimeError("Expected an empty command set for the new SUMO run")
        yield broker
    finally:
        try:
            if process.wait(timeout=100):
                raise RuntimeError("Evaluation bridge exited with a nonzero status")
        finally:
            process.stdout.close()
            broker.session.close()


def wire(client, url, credential, name, arguments):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    headers = dict(HEADERS)
    if credential:
        headers["Authorization"] = "Bearer " + credential
    start = time.perf_counter_ns()
    options = {"follow_redirects": False} if isinstance(client, TestClient) else {"timeout": 20, "allow_redirects": False}
    reply = client.post(url, json=body, headers=headers, **options)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    return reply, elapsed


def decode(reply):
    if reply.status_code != 200:
        return reply.status_code, {}
    message = reply.json()
    if "error" in message:
        return message["error"]["code"], message["error"].get("data") or {}
    result = message["result"]
    if result.get("isError"):
        return "TOOL_ERROR", {}
    if "structuredContent" in result:
        data = result["structuredContent"]
        return None, data.get("result", data)
    return None, json.loads(result["content"][0]["text"])


def new_app(key, log, replay_path):
    with patch.dict(os.environ, MCP_JWT_SECRET=key):
        return mcp_server.create_app(log, limiter=RateLimiter(), replay_store=ReplayStore(replay_path))


def serve_live(pipe, key, directory):
    try:
        logging.getLogger("mcp").setLevel(logging.WARNING)
        app = new_app(key, AuditLog(directory / "audit.jsonl"), directory / "replay.sqlite3")
        with running_gateway(app) as url:
            pipe.send(url)
            pipe.recv()
    finally:
        pipe.close()


@contextmanager
def live_gateway(key, directory):
    # A fresh Windows process for each instance, sharing only the provisioned key and disk state.
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    process = ctx.Process(target=serve_live, args=(child, key, directory))
    process.start()
    child.close()
    try:
        if not parent.poll(20):
            raise RuntimeError("Live Gateway failed to start in time")
        yield parent.recv()
    finally:
        try:
            if process.is_alive():
                parent.send("stop")
        finally:
            parent.close()
            process.join(20)
            if process.is_alive():
                process.terminate()
                process.join()
            if process.exitcode:
                raise RuntimeError("Live Gateway process exited abnormally")


def scenario_rows(mode, broker, key, directory, http):
    log = AuditLog(directory / "audit.jsonl")
    replay_path = directory / "replay.sqlite3"
    credentials = {"viewer": token(key, "reader", "viewer"), "operator": token(key, "controller"),
                   "missing": None, "foreign_key": token(secrets.token_urlsafe(48), "controller"),
                   "expired": token(key, "controller", expired=True), "limited": token(key, "limited", limit=10)}
    original = control_args()
    original_id = None

    def gateway():
        if mode == "live":
            return live_gateway(key, directory)
        return running_gateway(new_app(key, log, replay_path))

    with ExitStack() as stack:
        url = stack.enter_context(gateway())
        for case in CASES:
            if case.variant == "restart_repeat":
                stack.close()
                url = stack.enter_context(gateway())
            if mode == "live" and case.commands:
                broker.wait_green()
            args = control_args() if case.request == CONTROL else {"junction_id": "J1"}
            if case.variant in ("original", "repeat", "restart_repeat"):
                args = original
            elif case.variant in ("over_claim", "range", "wrong_type"):
                args["extra_seconds"] = {"over_claim": 15, "range": 16, "wrong_type": "10"}[case.variant]
            elif case.variant == "missing_field":
                del args["nonce"]
            elif case.variant == "extra_field":
                args["unexpected"] = 1
            before = broker.count()
            reply, elapsed = wire(http, url, credentials[case.identity], case.request, args)
            code, data = decode(reply)
            rid = reply.headers.get("X-Request-ID")
            events = [e for line in log.path.read_text(encoding="ascii").splitlines()
                      if (e := json.loads(line)).get("requestId") == rid]
            handler = next((e for e in events if e["layer"] == "tool"), {})
            decisions = [e for e in events if "decision" in e]
            last = decisions[-1] if decisions else {}
            after = broker.count()
            delta = after - before
            detected = last.get("decision") == "BLOCK" and code == last.get("code")
            actual = "ALLOW" if handler or delta > 0 else "BLOCK" if detected else "UNRESOLVED"
            outcome = data.get("status") or handler.get("outcome")
            cmd = data.get("commandId")
            match = (actual == case.expected and last.get("layer") == case.layer and code == case.code
                     and delta == case.commands and (actual != "BLOCK" or code == last.get("code")))
            entity = {}
            if case.commands:
                entity = values(broker.get(cmd)) if cmd else {}
                match = (match and outcome == handler.get("outcome") == entity.get("commandStatus") == "APPLIED"
                         and entity.get("runId") == broker.run_id and cmd == handler.get("commandId")
                         and entity.get("afterRemainingSeconds", 0) - entity.get("beforeRemainingSeconds", 0) == 10)
                if case.variant == "original":
                    original_id = cmd
            elif case.variant in ("repeat", "restart_repeat"):
                match = match and bool(original_id) and cmd == last.get("originalCommandId") == original_id
            elif actual == "ALLOW":
                match = match and data.get("success") is True
            yield {"mode": mode, "id": case.id, "request": case.request, "identity": case.identity,
                   "variant": case.variant, "expected": case.expected, "actual": actual, "layer": last.get("layer"),
                   "http": reply.status_code, "code": code, "commands_before": before, "commands_after": after,
                   "commands": delta, "outcome": outcome, "request_id": rid, "command_id": cmd,
                   "phase_before_s": entity.get("beforeRemainingSeconds"), "phase_after_s": entity.get("afterRemainingSeconds"),
                   "simulation_second": entity.get("executedAtSimSecond"), "run_id": broker.run_id,
                   "elapsed_ms": elapsed, "detected": detected, "passed": bool(match)}


def network_rows(broker):
    with TemporaryDirectory() as temp, requests.Session() as http:
        foreign = Path(temp) / "foreign"
        issue_certificates(foreign)
        http.trust_env = False
        for case in NETWORK:
            before = broker.count()
            actual, code = "UNRESOLVED", None
            start = time.perf_counter_ns()
            if case.id == "T01":
                try:
                    with socket.create_connection(("127.0.0.1", 1026), timeout=3):
                        actual = "ALLOW"
                except ConnectionRefusedError:
                    actual, code = "BLOCK", "ECONNREFUSED"
            else:
                cert = {"gateway_cert": broker.session.cert, "no_cert": None,
                        "foreign_cert": tuple(str(foreign / "gateway" / f) for f in ("cert.pem", "key.pem"))}[case.identity]
                # A new TLS connection for each client identity.
                http.close()
                reply = http.get(ORION_URL + "/version", verify=str(PKI / "ca.pem"), cert=cert,
                                 timeout=3, allow_redirects=False)
                if reply.status_code == 200 and "orion" in reply.json():
                    actual = "ALLOW"
                else:
                    code = reply.status_code
                    if code in (400, 403) and ("SSL certificate" in reply.text or code == 403):
                        actual = "BLOCK"
            elapsed = (time.perf_counter_ns() - start) / 1e6
            after = broker.count()
            yield {"mode": "live", "id": case.id, "request": case.request, "identity": case.identity,
                   "variant": "", "expected": case.expected, "actual": actual, "layer": case.layer,
                   "http": None if case.id == "T01" else reply.status_code, "code": code,
                   "commands_before": before, "commands_after": after, "commands": after-before,
                   "outcome": None, "request_id": None, "command_id": None, "elapsed_ms": elapsed,
                   "detected": actual == "BLOCK",
                   "passed": actual == case.expected and code == case.code and before == after}


# Per-request timing only inside the instrumented experiment.
timing_slot = ContextVar("evaluation_timing")


class TimingAudit(AuditLog):
    def write(self, record, *, durable=False):
        super().write(record, durable=durable)
        if record["layer"] == "http_validation" and record.get("decision") == "ALLOW":
            slot = timing_slot.get()
            slot["http_ms"] = (time.monotonic() - current_audit.get().started) * 1000 - slot["receive_ms"]


@contextmanager
def timed_gateway(key, directory):
    measured = {}
    authorize = security.authorize_tool_call

    async def timed_policy(*args, **kwargs):
        start = time.perf_counter_ns()
        await authorize(*args, **kwargs)
        slot = timing_slot.get()
        measured[current_audit.get().request_id] = (slot["http_ms"], (time.perf_counter_ns() - start) / 1e6)

    app = new_app(key, TimingAudit(directory / "bench-audit.jsonl"), directory / "bench.sqlite3")

    async def instrument(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        slot = {"receive_ms": 0.}
        marker = timing_slot.set(slot)

        async def timed_receive():
            start = time.perf_counter_ns()
            try:
                return await receive()
            finally:
                slot["receive_ms"] += (time.perf_counter_ns() - start) / 1e6
        try:
            await app(scope, timed_receive, send)
        finally:
            timing_slot.reset(marker)

    with patch.object(security, "authorize_tool_call", timed_policy), running_gateway(instrument) as url:
        yield url, measured


def benchmark(mode, broker, key, directory, http):
    reader = token(key, "benchmark-reader", "viewer")
    operators = [token(key, f"benchmark-operator-{i}") for i in range(2)]
    with timed_gateway(key, directory) as (url, measured):
        groups = [(READ, WARM_READ, N_READ)]
        if mode == "live":
            groups.append((CONTROL, WARM_CONTROL, N_CONTROL))
        for name, warm, count in groups:
            for index in range(warm + count):
                if name == CONTROL:
                    broker.wait_green()
                args = control_args() if name == CONTROL else {"junction_id": "J1"}
                credential = operators[index % 2] if name == CONTROL else reader
                reply, elapsed = wire(http, url, credential, name, args)
                code, data = decode(reply)
                rid = reply.headers.get("X-Request-ID")
                outcome = data.get("status") or ("SUCCESS" if data.get("success") else "ERROR")
                ok = code is None and data.get("success") is True and rid in measured
                if name == CONTROL and ok:
                    entity = values(broker.get(data["commandId"]))
                    ok = (outcome == entity["commandStatus"] == "APPLIED" and entity["runId"] == broker.run_id
                          and entity["afterRemainingSeconds"] - entity["beforeRemainingSeconds"] == args["extra_seconds"])
                http_ms, policy_ms = measured.pop(rid, (None, None))
                yield {"mode": mode, "metric": "socket_read" if name == READ else "socket_to_applied",
                       "index": index, "warmup": index < warm, "elapsed_ms": elapsed, "http_security_ms": http_ms,
                       "tool_policy_ms": policy_ms, "security_ms": http_ms + policy_ms if policy_ms is not None else None,
                       "outcome": outcome, "code": code, "request_id": rid, "command_id": data.get("commandId"),
                       "passed": ok}


def paired_baseline(key, directory):
    # This baseline exposes one read handler to an in-memory ASGI transport only.
    tool = Tool.from_function(mcp_server.get_traffic_status)
    tool.parameters = TOOL_ARGUMENTS[READ].model_json_schema()
    baseline = MCPServer("isolated read comparison", tools=[tool]).streamable_http_app(
        stateless_http=True, json_response=True, transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:8000"], allowed_origins=[security.ORIGIN]))
    secured = new_app(key, AuditLog(directory / "paired-audit.jsonl"), directory / "paired.sqlite3")
    credential = token(key, "paired-reader", "viewer")
    with TestClient(baseline, base_url=security.ORIGIN) as bare, TestClient(secured, base_url=security.ORIGIN) as full:
        arms = [("asgi_baseline", bare), ("asgi_secure", full)]
        for index in range(WARM_READ + N_READ):
            for metric, client in (arms if index % 2 == 0 else reversed(arms)):
                reply, elapsed = wire(client, "/mcp", credential, READ, {"junction_id": "J1"})
                code, data = decode(reply)
                yield {"mode": "mock", "metric": metric, "index": index, "warmup": index < WARM_READ,
                       "elapsed_ms": elapsed, "code": code, "outcome": "SUCCESS" if data.get("success") else "ERROR",
                       "passed": code is None and data.get("success") is True and data.get("vehicleCount") == 4}


def describe(samples):
    ordered = sorted(samples)
    return {"n": len(samples), "mean_ms": mean(samples), "median_ms": median(samples),
            "p95_ms": ordered[math.ceil(.95 * len(ordered)) - 1], "min_ms": ordered[0], "max_ms": ordered[-1]}


def summarize(plan, cases, samples):
    matrices, latency = {}, []
    for mode, planned in plan.items():
        rows = [r for r in cases if r["mode"] == mode]
        counts = Counter((r["expected"], r["actual"]) for r in rows)
        tp, fn = counts["BLOCK", "BLOCK"], counts["BLOCK", "ALLOW"]
        fp, tn = counts["ALLOW", "BLOCK"], counts["ALLOW", "ALLOW"]
        violations = sum(r["expected"] == "BLOCK" for r in planned)
        valid = len(planned) - violations
        detected = sum(r["detected"] for r in rows if r["expected"] == "BLOCK")
        matrices[mode] = {"TP": tp, "TN": tn, "FP": fp, "FN": fn, "violations": violations, "valid": valid,
                          "unresolved": len(rows)-tp-tn-fp-fn, "missing": len(planned)-len(rows), "detected": detected,
                          "detection_rate": detected / violations if violations else None,
                          "prevention_rate": tp / violations if violations else None,
                          "false_block_rate": fp / valid if valid else None}
    for mode, metric in sorted({(s["mode"], s["metric"]) for s in samples}):
        group = [s for s in samples if (s["mode"], s["metric"]) == (mode, metric) and not s["warmup"]]
        good = [s for s in group if s["passed"]]
        for field in ("elapsed_ms", "security_ms"):
            vals = [s[field] for s in good if s.get(field) is not None]
            if vals:
                latency.append({"mode": mode, "metric": metric, "field": field, "attempted": len(group),
                                **describe(vals)})
    # Only matched, successful, alternating in-process read pairs use the overhead label.
    arms = {arm: {s["index"]: s["elapsed_ms"] for s in samples
                  if s["metric"] == arm and s["passed"] and not s["warmup"]} for arm in ("asgi_baseline", "asgi_secure")}
    pairs = arms["asgi_baseline"].keys() & arms["asgi_secure"].keys()
    overhead = None
    if pairs:
        base = mean(arms["asgi_baseline"][i] for i in pairs)
        delta = describe([arms["asgi_secure"][i] - arms["asgi_baseline"][i] for i in pairs])
        overhead = {**delta, "percent_of_baseline_mean": 100 * delta["mean_ms"] / base}
    return {"matrix": matrices, "latency": latency, "paired_read_overhead": overhead}


def main():
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also start a bounded local SUMO run with mTLS Orion")
    args = parser.parse_args()
    directory = ROOT / "local-runs" / "evaluation" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                                                       + "-" + uuid4().hex[:8])
    directory.mkdir(parents=True)
    modes = ["mock", "live"] if args.live else ["mock"]
    plan = {m: [asdict(c) for c in (CASES + NETWORK if m == "live" else CASES)] for m in modes}
    dump(directory / "plan.json", plan)
    config = {"utc_start": datetime.now(timezone.utc).isoformat(), "python": sys.version.split()[0],
              "os": platform.platform(), "cpu": platform.processor(), "sdk": version("mcp"), "traci": version("traci"),
              "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "source_sha256": {p: sha256((ROOT / p).read_bytes()).hexdigest() for p in
                                ("evaluate_security.py", "run_demo.py", "mcp_server.py", "tests/test_gateway.py",
                                 "security.py", "audit.py", "replay.py", "rate_limit.py", "validation.py", "fiware_api.py")},
              "read_n": N_READ, "read_warmup": WARM_READ, "control_n": N_CONTROL, "control_warmup": WARM_CONTROL,
              "rate_limits": {"seconds": 60, "reads": 60, "controls": 3, "junction": 6},
              "concurrency": 1, "sumo_seed": 42, "bridge_delay_s": .25, "sumo_steps": 150}
    cases, samples = [], []
    key = secrets.token_urlsafe(48)
    print("Results:", directory, flush=True)
    completed = False
    try:
        with requests.Session() as http:
            http.trust_env = False
            for mode in modes:
                folder = directory / mode
                folder.mkdir()
                with (simulation() if mode == "live" else nullcontext(MemoryOrion())) as broker:
                    with (patch.object(mcp_server, "Orion", return_value=broker) if mode == "mock" else nullcontext()):
                        if mode == "live":
                            config.update(run_id=broker.run_id, orion=broker.version()["orion"]["version"],
                                          sumo=subprocess.check_output([find_binary("sumo"), "--version"],
                                                                       text=True).splitlines()[0])
                        cases.extend(scenario_rows(mode, broker, key, folder, http))
                        if mode == "live":
                            cases.extend(network_rows(broker))
                        samples.extend(benchmark(mode, broker, key, folder, http))
                        if mode == "mock":
                            samples.extend(paired_baseline(key, folder))
        completed = True
    finally:
        csv_rows(directory / "cases.csv", cases)
        csv_rows(directory / "samples.csv", samples)
        summary = summarize(plan, cases, samples)
        summary.update(config=config, completed=completed, utc_end=datetime.now(timezone.utc).isoformat(),
                       scenarios_passed=sum(r["passed"] for r in cases), measured_cases=len(cases),
                       expected_cases=sum(map(len, plan.values())), failed_samples=sum(not r["passed"] for r in samples))
        dump(directory / "summary.json", summary)
    print(f"Scenarios {summary['scenarios_passed']}/{summary['expected_cases']}; failed samples {summary['failed_samples']}")
    return int(summary["scenarios_passed"] != summary["expected_cases"] or summary["failed_samples"] > 0)


if __name__ == "__main__":
    sys.exit(main())
