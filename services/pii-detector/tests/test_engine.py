from dataclasses import fields
import math

import pytest

from app.engine import SUPPORTED_ENTITIES, DetectedEntity, DetectionEngine

_ENGINE = DetectionEngine()


class TestDetectionEngine:
    def test_detects_all_six_supported_entity_types(self) -> None:
        text = (
            "Priya Nair (priya.nair@example.in) has PAN ABCPE1234F, "
            "Aadhaar 2345 6789 0124, phone +91 98765 43210, and lives at "
            "Flat 402, MG Road, Indiranagar, Bengaluru 560038."
        )
        results = _ENGINE.detect(text, score_threshold=0.4)

        detected_types = {r.entity_type for r in results}
        assert detected_types == set(SUPPORTED_ENTITIES)

        # Ensure DetectedEntity never exposes raw text fields
        field_names = {f.name for f in fields(DetectedEntity)}
        assert field_names == {"entity_type", "start", "end", "score"}

    def test_score_threshold_filtering_and_validation(self) -> None:
        text = "Code ABCPE1234F and email ananya@example.in."
        low = _ENGINE.detect(text, score_threshold=0.4)
        high = _ENGINE.detect(text, score_threshold=0.95)

        assert len(low) >= 2
        assert all(r.score >= 0.95 for r in high)
        assert len(high) < len(low)

        for invalid in (-0.1, 1.1, math.nan, math.inf, -math.inf, True):
            with pytest.raises(ValueError):
                _ENGINE.detect(text, score_threshold=invalid)

    def test_entity_filtering_and_validation(self) -> None:
        text = (
            "Priya Nair (priya.nair@example.in) has PAN ABCPE1234F "
            "and phone +91 98765 43210."
        )
        filtered = _ENGINE.detect(
            text, score_threshold=0.4, entities=["IN_PAN", "EMAIL_ADDRESS", "IN_PAN"]
        )

        assert [r.entity_type for r in filtered] == ["EMAIL_ADDRESS", "IN_PAN"]
        assert _ENGINE.detect(text, entities=[]) == []

        with pytest.raises(ValueError):
            _ENGINE.detect(text, entities=["UNKNOWN_ENTITY"])

    def test_deterministic_ordering(self) -> None:
        text = (
            "Email rohan@example.in, phone +91 98765 43210, "
            "PAN ABCPE1234F, Aadhaar 234567890124."
        )
        first_run = _ENGINE.detect(text, score_threshold=0.4)
        second_run = _ENGINE.detect(text, score_threshold=0.4)

        assert first_run == second_run
        assert first_run == sorted(
            first_run,
            key=lambda item: (item.start, item.end, -item.score, item.entity_type),
        )

    def test_overlapping_detections_preserved_by_presidio(self) -> None:
        # Presidio 2.2.358 preserves overlapping spans across distinct entity types
        # (e.g., PERSON nested inside IN_ADDRESS) in deterministic order.
        text = "Residence: Flat 402, Priya Nair Street, Bengaluru 560038."
        results = _ENGINE.detect(text, score_threshold=0.4)

        assert [(r.entity_type, r.start, r.end) for r in results] == [
            ("IN_ADDRESS", 11, 56),
            ("PERSON", 21, 38),
        ]
        addr, person = results
        assert addr.start <= person.start < person.end <= addr.end

        # Nested IN_PHONE inside IN_ADDRESS is likewise preserved across entity types.
        phone_in_addr = "Flat 402, 9876543210, MG Road, Bengaluru 560038."
        nested = _ENGINE.detect(phone_in_addr, score_threshold=0.4)
        assert [(r.entity_type, r.start, r.end) for r in nested] == [
            ("IN_ADDRESS", 0, 47),
            ("IN_PHONE", 10, 20),
        ]

    def test_empty_and_whitespace_input_returns_empty(self) -> None:
        assert _ENGINE.detect("") == []
        assert _ENGINE.detect("   \n\t  ") == []
