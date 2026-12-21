from fastapi.testclient import TestClient

from app.engine import DetectionEngine
from app.main import create_app

_SHARED_ENGINE = DetectionEngine()


def _client() -> TestClient:
    return TestClient(create_app(engine=_SHARED_ENGINE))


class TestMaskEndpoint:
    def test_masks_pii_and_returns_non_identifying_metadata(self) -> None:
        raw_pan = "ABCPE1234F"
        raw_email = "ananya.verma@example.in"
        text = f"Contact {raw_email} with PAN {raw_pan}."

        with _client() as client:
            response = client.post("/mask", json={"text": text})

        assert response.status_code == 200
        body = response.json()
        assert body["masked_text"] == "Contact <EMAIL_ADDRESS> with PAN <IN_PAN>."
        assert body["entity_counts"] == {"EMAIL_ADDRESS": 1, "IN_PAN": 1}
        assert len(body["entities"]) == 2

        for item in body["entities"]:
            assert set(item.keys()) == {
                "entity_type",
                "start",
                "end",
                "score",
                "placeholder",
            }

        serialized = response.text
        assert raw_pan not in serialized
        assert raw_email not in serialized

    def test_overlapping_spans_count_only_selected_masks(self) -> None:
        text = "Residence: Flat 402, Priya Nair Street, Bengaluru 560038."

        with _client() as client:
            response = client.post("/mask", json={"text": text})

        assert response.status_code == 200
        body = response.json()
        assert body["masked_text"] == "Residence: <IN_ADDRESS>."
        assert body["entity_counts"] == {"IN_ADDRESS": 1}
        assert len(body["entities"]) == 1

    def test_entity_filtering_and_invalid_entity_returns_422(self) -> None:
        text = (
            "Priya Nair (priya.nair@example.in) has PAN ABCPE1234F "
            "and phone +91 98765 43210."
        )

        with _client() as client:
            filtered = client.post(
                "/mask",
                json={"text": text, "entities": ["IN_PAN"]},
            )
            invalid = client.post(
                "/mask",
                json={"text": text, "entities": ["UNKNOWN_ENTITY"]},
            )

        assert filtered.status_code == 200
        body = filtered.json()
        assert "<IN_PAN>" in body["masked_text"]
        assert "priya.nair@example.in" in body["masked_text"]
        assert body["entity_counts"] == {"IN_PAN": 1}

        assert invalid.status_code == 422
        for err in invalid.json()["detail"]:
            assert "input" not in err
            assert "ctx" not in err

    def test_invalid_inputs_return_422_without_leaking_raw_text(self) -> None:
        oversized = "A" * 50_001

        with _client() as client:
            empty_resp = client.post("/mask", json={"text": ""})
            blank_resp = client.post("/mask", json={"text": "   \n"})
            oversized_resp = client.post("/mask", json={"text": oversized})
            bool_true = client.post(
                "/mask", json={"text": "PAN ABCPE1234F", "score_threshold": True}
            )
            bool_false = client.post(
                "/mask", json={"text": "PAN ABCPE1234F", "score_threshold": False}
            )
            out_of_range = client.post(
                "/mask", json={"text": "PAN ABCPE1234F", "score_threshold": 1.5}
            )

        assert oversized not in oversized_resp.text
        for resp in (
            empty_resp,
            blank_resp,
            oversized_resp,
            bool_true,
            bool_false,
            out_of_range,
        ):
            assert resp.status_code == 422
            for err in resp.json()["detail"]:
                assert set(err.keys()) == {"loc", "msg", "type"}
                assert "input" not in err
                assert "ctx" not in err

    def test_detect_and_health_regressions(self) -> None:
        with _client() as client:
            health = client.get("/health")
            detect = client.post("/detect", json={"text": "PAN ABCPE1234F"})

        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "service": "dpdp-shield-pii-detector",
        }
        assert detect.status_code == 200
        assert len(detect.json()["entities"]) == 1
        assert detect.json()["entities"][0]["entity_type"] == "IN_PAN"
