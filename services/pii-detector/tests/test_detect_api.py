from fastapi.testclient import TestClient

from app.engine import SUPPORTED_ENTITIES, DetectionEngine
from app.main import create_app

_SHARED_ENGINE = DetectionEngine()


def _client() -> TestClient:
    return TestClient(create_app(engine=_SHARED_ENGINE))


class TestDetectEndpoint:
    def test_successful_detection_and_no_raw_text_in_response(self) -> None:
        raw_pan = "ABCPE1234F"
        raw_email = "ananya.verma@example.in"
        text = f"Contact {raw_email} with PAN {raw_pan}."

        with _client() as client:
            response = client.post("/detect", json={"text": text})

        assert response.status_code == 200
        body = response.json()
        assert "entities" in body
        assert len(body["entities"]) == 2

        for item in body["entities"]:
            assert set(item.keys()) == {"entity_type", "start", "end", "score"}

        serialized = response.text
        assert raw_pan not in serialized
        assert raw_email not in serialized
        assert text not in serialized

    def test_detects_all_supported_entity_types(self) -> None:
        text = (
            "Priya Nair (priya.nair@example.in) has PAN ABCPE1234F, "
            "Aadhaar 2345 6789 0124, phone +91 98765 43210, and lives at "
            "Flat 402, MG Road, Indiranagar, Bengaluru 560038."
        )

        with _client() as client:
            response = client.post("/detect", json={"text": text})

        assert response.status_code == 200
        detected_types = {item["entity_type"] for item in response.json()["entities"]}
        assert detected_types == set(SUPPORTED_ENTITIES)

    def test_entity_filtering(self) -> None:
        text = (
            "Priya Nair (priya.nair@example.in) has PAN ABCPE1234F "
            "and phone +91 98765 43210."
        )

        with _client() as client:
            response = client.post(
                "/detect",
                json={"text": text, "entities": ["IN_PAN", "EMAIL_ADDRESS"]},
            )
            invalid = client.post(
                "/detect",
                json={"text": text, "entities": ["UNKNOWN_ENTITY"]},
            )

        assert response.status_code == 200
        assert [item["entity_type"] for item in response.json()["entities"]] == [
            "EMAIL_ADDRESS",
            "IN_PAN",
        ]
        assert invalid.status_code == 422

    def test_invalid_score_threshold_returns_422_without_leaking_input(self) -> None:
        with _client() as client:
            low = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": -0.1},
            )
            high = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": 1.5},
            )
            bad_type = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": "high"},
            )
            bool_true = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": True},
            )
            bool_false = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": False},
            )
            valid_zero = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": 0.0},
            )
            valid_mid = client.post(
                "/detect",
                json={"text": "PAN ABCPE1234F", "score_threshold": 0.5},
            )

        assert valid_zero.status_code == 200
        assert valid_mid.status_code == 200

        for resp in (low, high, bad_type, bool_true, bool_false):
            assert resp.status_code == 422
            for err in resp.json()["detail"]:
                assert set(err.keys()) == {"loc", "msg", "type"}
                assert "input" not in err
                assert "ctx" not in err

    def test_empty_and_whitespace_text_returns_422(self) -> None:
        with _client() as client:
            empty_resp = client.post("/detect", json={"text": ""})
            blank_resp = client.post("/detect", json={"text": "   \n\t  "})
            missing_resp = client.post("/detect", json={})

        for resp in (empty_resp, blank_resp, missing_resp):
            assert resp.status_code == 422
            for err in resp.json()["detail"]:
                assert "input" not in err
                assert "ctx" not in err

    def test_text_exceeding_50000_chars_returns_422_without_echoing_text(self) -> None:
        oversized = "A" * 50_001

        with _client() as client:
            response = client.post("/detect", json={"text": oversized})

        assert response.status_code == 422
        assert oversized not in response.text
        for err in response.json()["detail"]:
            assert set(err.keys()) == {"loc", "msg", "type"}

    def test_health_endpoint_regression(self) -> None:
        with _client() as client:
            response = client.get("/health")

        assert response.status_code == 200
        assert response.json() == {
            "status": "ok",
            "service": "dpdp-shield-pii-detector",
        }
