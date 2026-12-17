import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from sentinelmind.services import HindsightError


ANALYSIS = {
    "attack_types": ["credential abuse"],
    "severity": "high",
    "evidence": ["Repeated failures followed by a successful login."],
    "possible_root_causes": ["Possible compromised credentials."],
    "recommendations": ["Review authentication scope and session activity."],
    "memory_informed_recommendations": ["Compare with confirmed lab credential incidents."],
}


class SentinelMindAppTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp_dir.name) / "test.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "DATABASE": self.database,
                "GROQ_API_KEY": "test-key",
                "HINDSIGHT_BASE_URL": "https://memory.example.invalid",
                "HINDSIGHT_API_KEY": "test-key",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    @patch("sentinelmind.services.retain_confirmed_outcome")
    @patch("sentinelmind.services.analyze_incident", return_value=ANALYSIS)
    @patch("sentinelmind.services.recall_confirmed_memories", return_value=["Confirmed lab resolution"])
    def test_analysis_recalls_memory_before_groq_and_shows_memory_informed_output(
        self, recall, analyze, _retain
    ):
        response = self.client.post(
            "/analyze",
            data={"description": "Lab SSH login pattern", "logs": "synthetic auth events"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        recall.assert_called_once()
        analyze.assert_called_once()
        self.assertEqual(analyze.call_args.args[-1], ["Confirmed lab resolution"])
        self.assertIn(b"Memory-informed recommendations", response.data)
        self.assertIn(b"credential abuse", response.data)

    @patch("sentinelmind.services.retain_confirmed_outcome")
    @patch("sentinelmind.services.analyze_incident", return_value=ANALYSIS)
    @patch("sentinelmind.services.recall_confirmed_memories", return_value=[])
    def test_only_analyst_confirmation_triggers_hindsight_retain(
        self, _recall, _analyze, retain
    ):
        self.client.post(
            "/analyze",
            data={"description": "Synthetic incident", "logs": "unverified synthetic logs"},
            follow_redirects=True,
        )
        retain.assert_not_called()

        response = self.client.get("/")
        self.assertIn(b"Confirm actual resolution", response.data)
        import re

        match = re.search(rb'/incidents/([^/]+)/confirm', response.data)
        self.assertIsNotNone(match)
        incident_id = match.group(1).decode()

        confirmation = "Analyst verified a test account was compromised; credentials rotated."
        response = self.client.post(
            f"/incidents/{incident_id}/confirm",
            data={"outcome": confirmation},
            follow_redirects=True,
        )
        self.assertIn(b"Confirm that the outcome is analyst-verified", response.data)
        retain.assert_not_called()

        response = self.client.post(
            f"/incidents/{incident_id}/confirm",
            data={"outcome": confirmation, "analyst_confirmed": "yes"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        retain.assert_called_once()
        self.assertIn(confirmation, retain.call_args.args[-1])
        self.assertNotIn("unverified synthetic logs", retain.call_args.args[-1])
        self.assertIn(b"stored", response.data)

    @patch("sentinelmind.services.analyze_incident", return_value=ANALYSIS)
    @patch(
        "sentinelmind.services.recall_confirmed_memories",
        side_effect=HindsightError("Hindsight is not configured."),
    )
    def test_analysis_reports_hindsight_unavailable_and_continues(self, _recall, _analyze):
        response = self.client.post(
            "/analyze",
            data={"description": "Synthetic incident", "logs": "synthetic events"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Analysis completed without Hindsight memory", response.data)

    def test_groq_missing_key_is_reported(self):
        app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "DATABASE": self.database,
                "GROQ_API_KEY": "",
                "HINDSIGHT_BASE_URL": "",
                "HINDSIGHT_API_KEY": "",
            }
        )
        response = app.test_client().post(
            "/analyze",
            data={"description": "Synthetic incident", "logs": ""},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Groq is not configured", response.data)

    def test_synthetic_examples_are_served_as_json(self):
        response = self.client.get("/api/examples")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/json")
        self.assertGreater(len(json.loads(response.data)), 0)

    @patch("sentinelmind.services.analyze_incident", return_value=ANALYSIS)
    @patch("sentinelmind.services.recall_confirmed_memories", return_value=[])
    def test_incident_history_survives_app_recreation(self, _recall, _analyze):
        self.client.post(
            "/analyze",
            data={"description": "Persistent synthetic case", "logs": "synthetic event"},
        )
        restarted_app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "DATABASE": self.database,
            }
        )
        response = restarted_app.test_client().get("/")
        self.assertIn(b"Persistent synthetic case", response.data)


if __name__ == "__main__":
    unittest.main()
