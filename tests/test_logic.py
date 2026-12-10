"""Unit tests: chạy nhanh, không cần mở SUMO/Docker cho phần logic."""
import types
import unittest
from unittest.mock import patch

from fiware_api import attr, values, Orion, TRAFFIC_ID
import run_demo


class FakeTrafficLight:
    def __init__(self, state="GGggrrrrGGggrrrr", remaining=10.0):
        self.state = state
        self.remaining = remaining
        self.calls = []

    def getRedYellowGreenState(self, tl_id):
        return self.state

    def getNextSwitch(self, tl_id):
        return self.remaining + 15.0

    def setPhaseDuration(self, tl_id, duration):
        self.calls.append((tl_id, duration))
        self.remaining = duration


class FakeSimulation:
    def getTime(self):
        return 15.0


class DemoTests(unittest.TestCase):
    def test_ngsi_attr_types(self):
        self.assertEqual(attr(True)["type"], "Boolean")
        self.assertEqual(attr(40)["type"], "Number")
        self.assertEqual(attr("RUNNING")["type"], "Text")
        self.assertEqual(values({"a": {"type": "Number", "value": 40}, "id": "J1"}), {"a": 40, "id": "J1"})

    def test_extend_green_success(self):
        lights = FakeTrafficLight()
        fake = types.SimpleNamespace(trafficlight=lights, simulation=FakeSimulation())
        with patch.object(run_demo, "traci", fake):
            result = run_demo.apply_command("J1", {"junctionId": "J1", "extraSeconds": 10})
        self.assertEqual(result["commandStatus"], "APPLIED")
        self.assertEqual(result["beforeRemainingSeconds"], 10.0)
        self.assertEqual(result["afterRemainingSeconds"], 20.0)
        self.assertEqual(lights.calls, [("J1", 20.0)])

    def test_reject_yellow(self):
        lights = FakeTrafficLight("yyyyrrrryyyyrrrr")
        fake = types.SimpleNamespace(trafficlight=lights, simulation=FakeSimulation())
        with patch.object(run_demo, "traci", fake):
            result = run_demo.apply_command("J1", {"junctionId": "J1", "extraSeconds": 10})
        self.assertEqual(result["commandStatus"], "REJECTED")
        self.assertEqual(lights.calls, [])

    def test_bridge_redacts_traci_failure_before_publishing(self):
        with patch("builtins.print") as output, patch.object(run_demo, "Orion") as broker, \
                patch.object(run_demo, "apply_command", side_effect=RuntimeError("PRIVATE_FIXTURE")):
            broker.pending.return_value = [{"id": "example"}]
            self.assertFalse(run_demo.process_pending(broker, "J1", "fixture"))
        result = values(broker.patch.call_args.args[1])
        self.assertEqual(result["commandStatus"], "FAILED")
        self.assertNotIn("PRIVATE_FIXTURE", result["resultMessage"])
        self.assertNotIn("PRIVATE_FIXTURE", str(output.call_args))

    def test_reject_invalid_seconds(self):
        lights = FakeTrafficLight()
        fake = types.SimpleNamespace(trafficlight=lights, simulation=FakeSimulation())
        with patch.object(run_demo, "traci", fake):
            result = run_demo.apply_command("J1", {"junctionId": "J1", "extraSeconds": 999})
        self.assertEqual(result["commandStatus"], "REJECTED")
        self.assertEqual(lights.calls, [])

    def test_reject_near_switch(self):
        lights = FakeTrafficLight(remaining=1.0)
        fake = types.SimpleNamespace(trafficlight=lights, simulation=FakeSimulation())
        with patch.object(run_demo, "traci", fake):
            result = run_demo.apply_command("J1", {"junctionId": "J1", "extraSeconds": 10})
        self.assertEqual(result["commandStatus"], "REJECTED")
        self.assertEqual(lights.calls, [])


    def test_process_pending_command(self):
        lights = FakeTrafficLight()
        fake_traci = types.SimpleNamespace(trafficlight=lights, simulation=FakeSimulation())

        class FakeOrion:
            def __init__(self):
                self.cmd = {"id": "urn:ngsi-ld:TrafficLightCommand:test", "junctionId": attr("J1"),
                            "extraSeconds": attr(10), "runId": attr("active-run"),
                            "commandStatus": attr("PENDING")}
                self.patches = []
            def pending(self, run_id):
                assert run_id == "active-run"
                return [self.cmd]
            def patch(self, entity_id, attrs):
                self.patches.append(attrs)
                self.cmd.update(attrs)

        db = FakeOrion()
        with patch.object(run_demo, "traci", fake_traci):
            changed = run_demo.process_pending(db, "J1", "active-run")
        self.assertTrue(changed)
        self.assertEqual([d["commandStatus"]["value"] for d in db.patches],
                         ["PROCESSING", "APPLIED"])
        self.assertEqual(lights.calls, [("J1", 20.0)])

    def test_upsert_existing_entity_appends_new_attrs(self):
        # Orion: POST create => 422 (Entity da co), POST attrs => 204
        class FakeResponse:
            def __init__(self, code): self.status_code = code
            def raise_for_status(self):
                if self.status_code >= 400: raise AssertionError(self.status_code)
        class FakeSession:
            def __init__(self): self.calls = []
            def post(self, url, json, timeout):
                self.calls.append((url, json))
                return FakeResponse(422 if url.endswith("/v2/entities") else 204)
        db = Orion()
        db.session = FakeSession()
        db.upsert_traffic({"vehicleCount": 40, "runId": "demo"})
        self.assertTrue(db.session.calls[1][0].endswith("/attrs"))
        self.assertEqual(db.session.calls[1][1]["runId"]["value"], "demo")
        self.assertEqual(db.session.calls[1][1]["vehicleCount"]["value"], 40)



class CountdownTests(unittest.TestCase):
    def setUp(self):
        tls = run_demo.traci.trafficlight
        self.phases = [tls.Phase(duration, state) for duration, state in
                       ((27, "Ggr"), (3, "yyr"), (27, "rrG"), (3, "rry"))]
        self.logic = tls.Logic("0", run_demo.traci.constants.TRAFFICLIGHT_TYPE_STATIC, 0, self.phases)

    def countdown(self, phase, remaining, indices):
        return run_demo.signal_countdown(self.logic, phase, self.phases[phase].state, remaining, indices)

    def test_green_and_red_follow_live_extension(self):
        for remaining in (11, 10, 20):
            self.assertEqual(self.countdown(0, remaining, (0, 1)), ("g", remaining))
            self.assertEqual(self.countdown(0, remaining, (2,)), ("r", remaining + 3))

    def test_transitions_and_wrap_to_next_green(self):
        self.assertEqual(self.countdown(1, 2, (0, 1)), ("y", 2))
        self.assertEqual(self.countdown(1, 2, (2,)), ("r", 2))
        self.assertEqual(self.countdown(2, 26.4, (0, 1)), ("r", 30))
        self.assertEqual(self.countdown(3, 1, (0, 1)), ("r", 1))
        self.assertEqual(self.countdown(0, 27, (0, 1)), ("g", 27))

    def test_explicit_successor_and_consecutive_green(self):
        self.phases[0].next = (2,)
        self.phases[2].state = "gGr"
        self.assertEqual(self.countdown(0, 4, (0, 1)), ("g", 31))

    def test_uncertain_program_or_approach(self):
        self.assertEqual(self.countdown(0, 8, (1, 2)), ("?", None))
        self.assertEqual(self.countdown(0, 8, ()), ("?", None))
        self.phases[0].next = (0,)
        self.assertEqual(self.countdown(0, 8, (2,)), ("r", None))
        self.phases[0].next = (1, 2)
        self.assertEqual(self.countdown(0, 8, (0,)), ("g", None))
        self.logic.type = run_demo.traci.constants.TRAFFICLIGHT_TYPE_ACTUATED
        self.assertEqual(self.countdown(2, 5, (0,)), ("r", None))


if __name__ == "__main__":
    unittest.main()
