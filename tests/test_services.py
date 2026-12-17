import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hindsight_client_api.exceptions import ApiException, NotFoundException
from sentinelmind.services import (
    GroqError,
    HindsightError,
    analyze_incident,
    recall_confirmed_memories,
    retain_confirmed_outcome,
)


class HindsightServiceTests(unittest.TestCase):
    @patch("hindsight_client.Hindsight")
    def test_recall_uses_documented_sdk_and_returns_fact_text(self, hindsight_class):
        client = hindsight_class.return_value
        client.__enter__.return_value = client
        client.recall.return_value.results = [
            SimpleNamespace(text="Confirmed password rotation outcome"),
            SimpleNamespace(text=""),
        ]

        results = recall_confirmed_memories(
            "https://cloud.example.invalid",
            "test-token",
            "sentinelmind-incidents",
            "similar synthetic incident",
        )

        self.assertEqual(results, ["Confirmed password rotation outcome"])
        hindsight_class.assert_called_once_with(
            base_url="https://cloud.example.invalid",
            api_key="test-token",
            timeout=30.0,
        )
        client.recall.assert_called_once_with(
            bank_id="sentinelmind-incidents",
            query="similar synthetic incident",
            types=["world", "experience", "observation"],
            max_tokens=1200,
            budget="mid",
        )

    @patch("hindsight_client.Hindsight")
    def test_missing_bank_is_created_and_recall_retried(self, hindsight_class):
        client = hindsight_class.return_value
        client.__enter__.return_value = client
        client.recall.side_effect = [
            NotFoundException(status=404, reason="Not Found"),
            SimpleNamespace(results=[]),
        ]

        results = recall_confirmed_memories(
            "https://cloud.example.invalid",
            "test-token",
            "sentinelmind-incidents",
            "similar synthetic incident",
        )

        self.assertEqual(results, [])
        client.create_bank.assert_called_once_with(
            bank_id="sentinelmind-incidents"
        )
        self.assertEqual(client.recall.call_count, 2)

    @patch("hindsight_client.Hindsight")
    def test_recall_logs_safe_diagnostics_without_exception_message(
        self, hindsight_class
    ):
        client = hindsight_class.return_value
        client.__enter__.return_value = client
        secret = "sensitive-test-token"
        original_error = ApiException(
            status=503,
            reason="Unavailable",
            body=f"Authorization: Bearer {secret}",
        )
        client.recall.side_effect = original_error

        with self.assertLogs("sentinelmind.services", level="ERROR") as captured:
            with self.assertRaises(HindsightError) as raised:
                recall_confirmed_memories(
                    "https://cloud.example.invalid",
                    "test-token",
                    "sentinelmind-incidents",
                    "similar synthetic incident",
                )

        self.assertIs(raised.exception.__cause__, original_error)
        output = "\n".join(captured.output)
        self.assertIn("ApiException", output)
        self.assertIn("HTTP 503", output)
        self.assertIn("Traceback (most recent call last)", output)
        self.assertNotIn(secret, output)

    @patch("hindsight_client.Hindsight")
    def test_retain_stores_only_confirmed_outcome_with_stable_document_id(
        self, hindsight_class
    ):
        client = hindsight_class.return_value
        client.__enter__.return_value = client

        retain_confirmed_outcome(
            "https://cloud.example.invalid",
            "test-token",
            "sentinelmind-incidents",
            "incident-123",
            "Analyst verified scheduled task misconfiguration and corrected its schedule.",
        )

        client.retain.assert_called_once_with(
            bank_id="sentinelmind-incidents",
            content=(
                "Analyst-confirmed incident outcome: Analyst verified scheduled "
                "task misconfiguration and corrected its schedule."
            ),
            context="analyst-confirmed cybersecurity incident resolution",
            document_id="sentinelmind-confirmed-incident-123",
            metadata={"source": "analyst-confirmed", "incident_id": "incident-123"},
            retain_async=False,
        )

    def test_missing_hindsight_configuration_is_an_explicit_error(self):
        with self.assertRaisesRegex(HindsightError, "not configured"):
            recall_confirmed_memories("", "", "sentinelmind-incidents", "synthetic query")

    @patch("groq.Groq")
    def test_groq_failure_logs_redacted_traceback_and_preserves_cause(self, groq_class):
        original_error = RuntimeError("Authorization: Bearer sensitive-test-token")
        original_error.status_code = 401
        groq_class.return_value.chat.completions.create.side_effect = original_error

        with self.assertLogs("sentinelmind.services", level="ERROR") as captured:
            with self.assertRaises(GroqError) as raised:
                analyze_incident("not-logged", "test-model", "test", "", [])

        self.assertIs(raised.exception.__cause__, original_error)
        output = "\n".join(captured.output)
        self.assertIn("Traceback (most recent call last)", output)
        self.assertIn("RuntimeError", output)
        self.assertIn("HTTP 401", output)
        self.assertNotIn("sensitive-test-token", output)


if __name__ == "__main__":
    unittest.main()
