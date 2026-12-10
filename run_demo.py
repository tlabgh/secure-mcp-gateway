"""SUMO TraCI simulator bridge to FIWARE Orion NGSI-v2.

Chay CHUNG voi MCP Client trong terminal khac; lenh MCP di qua Orion.
Bridge authenticates to the local Orion proxy with its own client certificate.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid

import requests
import traci
from fiware_api import Orion, attr, values

ROOT = Path(__file__).resolve().parent
NET_DIR = ROOT / "network"
APPROACH_LANES = ["N_in_0", "S_in_0", "E_in_0", "W_in_0"]
SIGNAL_COLORS = {"g": (35, 227, 133), "y": (255, 191, 35),
                 "r": (250, 68, 69), "?": (150, 156, 160)}


def find_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    home = os.environ.get("SUMO_HOME")
    if home:
        for suffix in (".exe", ""):
            item = Path(home) / "bin" / (name + suffix)
            if item.exists():
                return str(item)
    raise RuntimeError(f"Khong tim thay {name}. Cai SUMO va them bin vao PATH/SUMO_HOME.")


def build_network() -> None:
    path = NET_DIR / "cross.net.xml"
    if path.is_file():
        return
    print("[BUILD] Tao mang giao thong J1", flush=True)
    subprocess.run([find_binary("netconvert"),
        "--node-files", str(NET_DIR / "cross.nod.xml"),
        "--edge-files", str(NET_DIR / "cross.edg.xml"),
        "--output-file", str(path),
        "--tls.yellow.time", "3", "--tls.cycle.time", "60"], check=True)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def add_countdowns(tl_id):
    """Place a display on the right shoulder of each incoming lane at its stop line."""
    links = traci.trafficlight.getControlledLinks(tl_id)
    displays = {}
    for lane in APPROACH_LANES:
        indices = tuple(i for i, group in enumerate(links) if any(link[0] == lane for link in group))
        (x0, y0), (x, y) = traci.lane.getShape(lane)[-2:]
        length = math.hypot(x - x0, y - y0)
        dx, dy = (x - x0) / length, (y - y0) / length
        poi = f"{tl_id}.clock.{lane}"
        traci.poi.add(poi, x + 4.8 * dy - dx, y - 4.8 * dx - dy,
                      SIGNAL_COLORS["?"], poiType="--", layer=25, width=1.0, height=1.0)
        displays[poi] = indices
    return displays


def signal_color(state, indices):
    if not indices or max(indices) >= len(state):
        return "?"
    colors = {state[i].lower() for i in indices}
    return colors.pop() if len(colors) == 1 else "?"


def signal_countdown(logic, phase_index, state, remaining, indices):
    """Return the live color and whole seconds to its change (to green for red)."""
    color = signal_color(state, indices)
    if color not in ("r", "y", "g"):
        return "?", None
    if logic is None or logic.type != traci.constants.TRAFFICLIGHT_TYPE_STATIC:
        return color, None
    phases = logic.phases
    if not 0 <= phase_index < len(phases) or phases[phase_index].state != state:
        return color, None
    seconds = max(0.0, remaining)
    visited = set()
    while phase_index not in visited:
        visited.add(phase_index)
        successors = phases[phase_index].next
        if len(successors) > 1:
            break
        phase_index = successors[0] if successors else (phase_index + 1) % len(phases)
        if not 0 <= phase_index < len(phases):
            break
        phase = phases[phase_index]
        next_color = signal_color(phase.state, indices)
        if next_color not in ("r", "y", "g", "u"):  # u = red + yellow
            break
        if color == "r":
            reached_end = next_color == "g"
        else:
            reached_end = next_color != color
        if reached_end:
            return color, math.ceil(seconds)
        seconds += phase.duration
    return color, None


def update_countdowns(tl_id, displays):
    tls = traci.trafficlight
    program = tls.getProgram(tl_id)
    logic = next((p for p in tls.getAllProgramLogics(tl_id) if p.programID == program), None)
    phase = tls.getPhase(tl_id)
    state = tls.getRedYellowGreenState(tl_id)
    remaining = tls.getNextSwitch(tl_id) - traci.simulation.getTime()
    for poi, indices in displays.items():
        color, seconds = signal_countdown(logic, phase, state, remaining, indices)
        traci.poi.setColor(poi, SIGNAL_COLORS[color])
        traci.poi.setType(poi, "--" if seconds is None else f"{seconds:02d}")


def snapshot(tl_id: str, run_id: str, status: str = "RUNNING") -> dict:
    ids = traci.vehicle.getIDList()
    speeds = [traci.vehicle.getSpeed(vehicle) * 3.6 for vehicle in ids]
    now = traci.simulation.getTime()
    remaining = max(0.0, traci.trafficlight.getNextSwitch(tl_id) - now)
    return {
        "vehicleCount": len(ids),
        "haltingVehicles": sum(traci.lane.getLastStepHaltingNumber(lane) for lane in APPROACH_LANES),
        "averageSpeedKmH": round(sum(speeds)/len(speeds), 1) if speeds else 0.0,
        "trafficLightState": traci.trafficlight.getRedYellowGreenState(tl_id),
        "phaseIndex": traci.trafficlight.getPhase(tl_id),
        "phaseRemainingSeconds": round(remaining, 1),
        "simulationSecond": round(now, 1),
        "simulationStatus": status,
        "updatedAt": utc_now(),
        "runId": run_id,
    }


def apply_command(tl_id: str, cmd: dict) -> dict:
    """TraCI chi duoc goi tu tien trinh dang so huu SUMO simulation."""
    if cmd.get("junctionId") != "J1":
        return {"commandStatus": "REJECTED", "resultMessage": "Chi ho tro J1"}
    amount = cmd.get("extraSeconds")
    if type(amount) is not int or not 5 <= amount <= 15:
        return {"commandStatus": "REJECTED", "resultMessage": "extraSeconds phai 5..15"}
    state = traci.trafficlight.getRedYellowGreenState(tl_id)
    if not any(c in "gG" for c in state) or "y" in state or "Y" in state:
        return {"commandStatus": "REJECTED", "resultMessage": "Pha hien tai khong phai pha xanh"}
    now = traci.simulation.getTime()
    remaining = max(0.0, traci.trafficlight.getNextSwitch(tl_id) - now)
    if remaining < 2.0:
        return {"commandStatus": "REJECTED", "resultMessage": "Pha xanh sap ket thuc (<2s)"}
    traci.trafficlight.setPhaseDuration(tl_id, remaining + amount)
    after = max(0.0, traci.trafficlight.getNextSwitch(tl_id) - now)
    return {"commandStatus": "APPLIED", "resultMessage": f"Da keo dai pha xanh them {amount}s",
            "beforeRemainingSeconds": round(remaining,1),
            "afterRemainingSeconds": round(after,1),
            "executedAtSimSecond": round(now,1)}


def process_pending(orion: Orion, tl_id: str, run_id: str) -> bool:
    """Moi lenh PENDING trong phien hien tai duoc xu ly mot lan."""
    modified = False
    for raw in orion.pending(run_id):
        cmd = values(raw)
        entity_id = cmd["id"]
        orion.patch(entity_id, {"commandStatus": attr("PROCESSING")})
        try:
            result = apply_command(tl_id, cmd)
        except Exception:
            result = {"commandStatus": "FAILED", "resultMessage": "TraCI khong xac nhan duoc ket qua dieu khien."}
        orion.patch(entity_id, {key: attr(value) for key, value in result.items()})
        print("[COMMAND] " + json.dumps({"id": entity_id, **result}, ensure_ascii=False), flush=True)
        modified = modified or result["commandStatus"] == "APPLIED"
    return modified


def main() -> None:
    parser = argparse.ArgumentParser(description="SUMO J1 TraCI <-> FIWARE Orion bridge")
    parser.add_argument("--headless", action="store_true", help="Chay SUMO khong giao dien")
    parser.add_argument("--fiware", action="store_true", help="Bat dong bo va nhan lenh Orion")
    parser.add_argument("--orion", help="HTTPS origin of the local mTLS proxy")
    parser.add_argument("--seconds", type=int, default=1200)
    parser.add_argument("--delay", type=float, default=0.2, help="Thoi gian thuc nghi moi buoc mo phong")
    parser.add_argument("--auto-extend", action="store_true", help="Demo cu: tu tang 10s o giay 15")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600 or args.delay < 0:
        parser.error("--seconds phai tu 1..3600 va --delay >= 0")
    if args.auto_extend and args.fiware:
        parser.error("Khong bat --auto-extend cung voi --fiware; dung MCP de ra lenh")
    build_network()
    orion = None
    if args.fiware:
        # Fail-fast: neu Orion tat thi thong bao thay vi chay SUMO khong co bridge.
        try:
            orion = Orion(args.orion, service="bridge")
            orion.version()
        except (OSError, ValueError) as exc:
            parser.error(f"Khong ket noi duoc toi Orion qua mTLS: {exc}")

    cmd = [find_binary("sumo" if args.headless else "sumo-gui"),
           "-c", str(NET_DIR / "cross.sumocfg"), "--start", "--seed", "42"]
    run_id = str(uuid.uuid4())
    started = False
    tl_id = None
    auto_used = False
    try:
        traci.start(cmd)
        started = True
        lights = traci.trafficlight.getIDList()
        if not lights:
            raise RuntimeError("Mang giao thong khong co traffic light")
        tl_id = lights[0]
        displays = {} if args.headless else add_countdowns(tl_id)
        if displays:
            update_countdowns(tl_id, displays)
        print(f"[INFO] Traffic light ID={tl_id}, runId={run_id}", flush=True)
        for _ in range(args.seconds):
            traci.simulationStep()
            step = int(traci.simulation.getTime())
            current = snapshot(tl_id, run_id)
            if args.auto_extend and not auto_used and step >= 15:
                outcome = apply_command(tl_id, {"junctionId": "J1", "extraSeconds": 10})
                if outcome["commandStatus"] == "APPLIED":
                    auto_used = True
                    print("[AUTO] " + outcome["resultMessage"], flush=True)
                    current = snapshot(tl_id, run_id)

            if orion:
                # Publish dau tien som de MCP Client biet phien dang chay
                if step == 1 or step % 5 == 0:
                    try:
                        orion.upsert_traffic(current)
                        print(f"[FIWARE] update t={step}s count={current['vehicleCount']}", flush=True)
                    except requests.RequestException as exc:
                        print(f"[FIWARE ERROR] publish: {exc}", flush=True)
                if step % 2 == 0:
                    try:
                        if process_pending(orion, tl_id, run_id):
                            current = snapshot(tl_id, run_id)
                            orion.upsert_traffic(current)
                    except requests.RequestException as exc:
                        print(f"[FIWARE ERROR] control: {exc}", flush=True)
            if displays:
                update_countdowns(tl_id, displays)
            if step % 10 == 0:
                print("[TRAFFIC] " + json.dumps(current, ensure_ascii=False), flush=True)
            if args.delay:
                time.sleep(args.delay)
    except KeyboardInterrupt:
        print("[INFO] Dung demo theo yeu cau nguoi dung", flush=True)
    finally:
        if started:
            if orion and tl_id:
                try:
                    orion.upsert_traffic(snapshot(tl_id, run_id, "STOPPED"))
                    print("[FIWARE] Marked simulation STOPPED", flush=True)
                except (requests.RequestException, Exception) as exc:
                    print(f"[WARN] Khong cap nhat duoc trang thai STOPPED: {exc}", flush=True)
            traci.close(False)


if __name__ == "__main__":
    main()
