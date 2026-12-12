import unittest
from datetime import datetime, timedelta

from backend.ransomware.simulator import generate_activity
from backend.ransomware.detector import analyse_activity


class TestRansomwareDetection(unittest.TestCase):

    def test_normal_simulation(self):
        result = generate_activity("normal")
        self.assertEqual(result["event_count"], 3)
        self.assertTrue(result["simulated"])

    def test_suspicious_simulation(self):
        result = generate_activity("suspicious")
        self.assertEqual(result["event_count"], 5)

    def test_normal_detection(self):
        result = analyse_activity(generate_activity("normal"))
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")
        self.assertFalse(result["alert"])

    def test_suspicious_detection(self):
        result = analyse_activity(generate_activity("suspicious"))
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "Critical")
        self.assertTrue(result["alert"])

    def test_explainable_indicators(self):
        result = analyse_activity(generate_activity("suspicious"))
        self.assertEqual(len(result["indicators"]), 3)

    def test_unique_event_ids(self):
        simulation = generate_activity("suspicious")
        ids = [event["event_id"] for event in simulation["events"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_invalid_scenario(self):
        with self.assertRaises(ValueError):
            generate_activity("invalid")

    def test_non_simulated_input(self):
        simulation = generate_activity("normal")
        simulation["simulated"] = False
        with self.assertRaises(ValueError):
            analyse_activity(simulation)

    def test_non_simulated_event(self):
        simulation = generate_activity("normal")
        simulation["events"][0]["simulated"] = False
        with self.assertRaises(ValueError):
            analyse_activity(simulation)

    def test_duplicate_events(self):
        simulation = generate_activity("normal")
        simulation["events"].append(simulation["events"][0].copy())
        with self.assertRaises(ValueError):
            analyse_activity(simulation)

    def test_simulation_id_mismatch(self):
        simulation = generate_activity("normal")
        simulation["events"][0]["simulation_id"] = "incorrect"
        with self.assertRaises(ValueError):
            analyse_activity(simulation)

    def test_empty_activity(self):
        simulation = generate_activity("normal")
        simulation["events"] = []
        simulation["event_count"] = 0
        result = analyse_activity(simulation)
        self.assertEqual(result["risk_score"], 0)
        self.assertFalse(result["alert"])

    def test_slow_activity(self):
        simulation = generate_activity("suspicious")
        start = datetime.fromisoformat(
            simulation["events"][0]["timestamp"]
        )

        for index, event in enumerate(simulation["events"]):
            event["timestamp"] = (
                start + timedelta(seconds=index * 60)
            ).isoformat()

        result = analyse_activity(simulation)
        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "Medium")
        self.assertFalse(result["alert"])


if __name__ == "__main__":
    unittest.main()
