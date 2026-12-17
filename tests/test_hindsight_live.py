import os
import unittest
import uuid

from sentinelmind.services import recall_confirmed_memories, retain_confirmed_outcome


@unittest.skipUnless(
    os.getenv("RUN_HINDSIGHT_INTEGRATION") == "1"
    and os.getenv("HINDSIGHT_BASE_URL")
    and os.getenv("HINDSIGHT_API_KEY"),
    "Set RUN_HINDSIGHT_INTEGRATION=1 and Hindsight Cloud credentials to run live checks.",
)
class HindsightCloudIntegrationTests(unittest.TestCase):
    def test_retain_recall_and_new_client_recall(self):
        bank_id = os.getenv("HINDSIGHT_BANK_ID", "sentinelmind-incidents")
        incident_id = uuid.uuid4().hex
        confirmed_outcome = (
            f"Synthetic integration-test outcome {incident_id}: analyst confirmed "
            "the training alert was a benign scheduled task and resolved it by correcting its schedule."
        )
        retain_confirmed_outcome(
            os.environ["HINDSIGHT_BASE_URL"],
            os.environ["HINDSIGHT_API_KEY"],
            bank_id,
            incident_id,
            confirmed_outcome,
        )

        first_recall = recall_confirmed_memories(
            os.environ["HINDSIGHT_BASE_URL"],
            os.environ["HINDSIGHT_API_KEY"],
            bank_id,
            f"synthetic integration-test outcome {incident_id}",
        )
        second_recall = recall_confirmed_memories(
            os.environ["HINDSIGHT_BASE_URL"],
            os.environ["HINDSIGHT_API_KEY"],
            bank_id,
            f"synthetic integration-test outcome {incident_id}",
        )
        self.assertTrue(any(incident_id in item for item in first_recall + second_recall))


if __name__ == "__main__":
    unittest.main()
