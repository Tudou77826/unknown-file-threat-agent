from fastapi.testclient import TestClient

from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app


class FakeRunService:
    def start(self, dataset_id, profile_id):
        assert dataset_id == "c2-benign-reference"
        assert profile_id == "l3-attribution-and-assets"
        return "ai-test"

    def get_investigation(self, run_id):
        if run_id != "ai-test":
            return None

        class Payload:
            @staticmethod
            def model_dump(mode="json"):
                return {
                    "run": {
                        "run_id": "ai-test",
                        "status": "running",
                        "stage": "investigating",
                    },
                    "reference_dataset_id": "c2-benign-reference",
                    "profile_id": "l3-attribution-and-assets",
                    "events": [],
                    "investigation_report": None,
                    "response_plan": None,
                }

        return Payload()


def test_workbench_api_can_start_and_observe_ai_run():
    client = TestClient(create_app(InMemoryCaseReadStore(), FakeRunService()))
    formal_started = client.post(
        "/api/investigations",
        json={
            "reference_dataset_id": "c2-benign-reference",
            "profile_id": "l3-attribution-and-assets",
        },
    )
    assert formal_started.status_code == 202
    assert formal_started.json()["location"] == "/api/runs/ai-test"
    formal_observed = client.get("/api/runs/ai-test")
    assert formal_observed.status_code == 200
    assert formal_observed.json()["run"]["stage"] == "investigating"
    # The demo playbook has been retired; the legacy route must stay gone.
    assert client.get("/demo/c2-benign-reference").status_code == 404
