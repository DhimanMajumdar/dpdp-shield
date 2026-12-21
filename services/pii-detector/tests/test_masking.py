from dataclasses import fields
import math

import pytest

from app.engine import DetectedEntity, DetectionEngine
from app.masking import MaskedEntity, MaskingEngine, MaskingResult, apply_masks

_DETECTION_ENGINE = DetectionEngine()
_MASKING_ENGINE = MaskingEngine(_DETECTION_ENGINE)


class TestApplyMasks:
    def test_masks_multiple_and_repeated_entities_preserving_text(self) -> None:
        text = "Primary PAN ABCPE1234F, backup PAN AAACF9988K."
        spans = [
            DetectedEntity("IN_PAN", 12, 22, 0.85),
            DetectedEntity("IN_PAN", 35, 45, 0.85),
        ]

        result = apply_masks(text, spans)

        assert result.masked_text == "Primary PAN <IN_PAN>, backup PAN <IN_PAN>."
        assert result.entity_counts == {"IN_PAN": 2}
        assert len(result.entities) == 2
        assert all(e.placeholder == "<IN_PAN>" for e in result.entities)

    def test_preserves_adjacent_spans(self) -> None:
        # "ABCPE1234F" [0,10) immediately followed by "a@b.in" [10,16)
        text = "ABCPE1234Fa@b.in!"
        spans = [
            DetectedEntity("IN_PAN", 0, 10, 0.8),
            DetectedEntity("EMAIL_ADDRESS", 10, 16, 0.9),
        ]

        result = apply_masks(text, spans)

        assert result.masked_text == "<IN_PAN><EMAIL_ADDRESS>!"
        assert result.entity_counts == {"IN_PAN": 1, "EMAIL_ADDRESS": 1}

    def test_overlap_policy_higher_score_wins_and_counts_match_selected(self) -> None:
        text = "Residence: Flat 402, Priya Nair Street, Bengaluru 560038."
        spans = [
            DetectedEntity("IN_ADDRESS", 11, 56, 1.0),
            DetectedEntity("PERSON", 21, 38, 0.85),
        ]

        result = apply_masks(text, spans)

        assert result.masked_text == "Residence: <IN_ADDRESS>."
        assert [e.entity_type for e in result.entities] == ["IN_ADDRESS"]
        assert result.entity_counts == {"IN_ADDRESS": 1}

    def test_overlap_policy_equal_score_prefers_longer_then_tie_breakers(self) -> None:
        text = "Flat 402, Priya Nair Street, Bengaluru 560038"
        longer_vs_shorter = [
            DetectedEntity("PERSON", 10, 27, 0.8),
            DetectedEntity("IN_ADDRESS", 0, 45, 0.8),
        ]

        result = apply_masks(text, longer_vs_shorter)
        assert result.masked_text == "<IN_ADDRESS>"
        assert result.entity_counts == {"IN_ADDRESS": 1}

        # Identical span & score: deterministic tie-breaker by entity_type ascending
        same_span = [
            DetectedEntity("PERSON", 0, 8, 0.8),
            DetectedEntity("IN_PAN", 0, 8, 0.8),
        ]
        tie_result = apply_masks("Flat 402", same_span)
        assert tie_result.masked_text == "<IN_PAN>"
        assert tie_result.entity_counts == {"IN_PAN": 1}

    def test_rejects_invalid_and_out_of_range_spans_safely(self) -> None:
        text = "PAN ABCPE1234F"
        invalid_cases = [
            DetectedEntity("IN_PAN", -1, 5, 0.5),
            DetectedEntity("IN_PAN", 0, len(text) + 1, 0.5),
            DetectedEntity("IN_PAN", 5, 5, 0.5),
            DetectedEntity("IN_PAN", 8, 4, 0.5),
            DetectedEntity("UNKNOWN", 0, 3, 0.5),
            DetectedEntity("IN_PAN", 0, 3, 1.5),
            DetectedEntity("IN_PAN", 0, 3, math.nan),
        ]

        for bad in invalid_cases:
            with pytest.raises(ValueError) as exc_info:
                apply_masks(text, [bad])
            assert "ABCPE1234F" not in str(exc_info.value)


class TestMaskingEngine:
    def test_masks_all_six_entity_types_and_omits_raw_pii_fields(self) -> None:
        raw_name = "Priya Nair"
        raw_email = "priya.nair@example.in"
        raw_pan = "ABCPE1234F"
        raw_aadhaar = "2345 6789 0124"
        raw_phone = "+91 98765 43210"
        raw_addr = "Flat 402, MG Road, Indiranagar, Bengaluru 560038"

        text = (
            f"{raw_name} ({raw_email}) has PAN {raw_pan}, "
            f"Aadhaar {raw_aadhaar}, phone {raw_phone}, and lives at {raw_addr}."
        )

        result = _MASKING_ENGINE.mask(text, score_threshold=0.4)

        for raw in (raw_name, raw_email, raw_pan, raw_aadhaar, raw_phone, raw_addr):
            assert raw not in result.masked_text

        assert "<IN_PAN>" in result.masked_text
        assert "<IN_AADHAAR>" in result.masked_text
        assert "<IN_PHONE>" in result.masked_text
        assert "<IN_ADDRESS>" in result.masked_text
        assert "<EMAIL_ADDRESS>" in result.masked_text
        assert "<PERSON>" in result.masked_text

        assert {f.name for f in fields(MaskedEntity)} == {
            "entity_type",
            "start",
            "end",
            "score",
            "placeholder",
        }
        assert {f.name for f in fields(MaskingResult)} == {
            "masked_text",
            "entities",
            "entity_counts",
        }

    def test_overlapping_detections_from_engine_resolved_cleanly(self) -> None:
        text = "Residence: Flat 402, Priya Nair Street, Bengaluru 560038."
        result = _MASKING_ENGINE.mask(text, score_threshold=0.4)

        assert result.masked_text == "Residence: <IN_ADDRESS>."
        assert len(result.entities) == 1
        assert result.entity_counts == {"IN_ADDRESS": 1}

    def test_non_pii_and_empty_text_preserved(self) -> None:
        plain = "The weather in Bengaluru is pleasant today."
        plain_res = _MASKING_ENGINE.mask(plain)
        assert plain_res.masked_text == plain
        assert plain_res.entities == []
        assert plain_res.entity_counts == {}

        empty_res = _MASKING_ENGINE.mask("   ")
        assert empty_res.masked_text == "   "
        assert empty_res.entities == []
        assert empty_res.entity_counts == {}
