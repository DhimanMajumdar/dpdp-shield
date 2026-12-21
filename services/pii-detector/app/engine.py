from collections.abc import Sequence
from dataclasses import dataclass
import math

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import SpacyNlpEngine
from presidio_analyzer.predefined_recognizers import EmailRecognizer, SpacyRecognizer

from app.recognizers import (
    IndiaAadhaarRecognizer,
    IndiaAddressRecognizer,
    IndiaPanRecognizer,
    IndiaPhoneRecognizer,
)

SUPPORTED_ENTITIES: tuple[str, ...] = (
    "IN_PAN",
    "IN_AADHAAR",
    "IN_PHONE",
    "IN_ADDRESS",
    "EMAIL_ADDRESS",
    "PERSON",
)

_SUPPORTED_ENTITY_SET = frozenset(SUPPORTED_ENTITIES)


@dataclass(frozen=True)
class DetectedEntity:
    """Metadata for a single detected PII span without raw text."""

    entity_type: str
    start: int
    end: int
    score: float


class DetectionEngine:
    """Reusable Indian PII detection engine backed by Presidio."""

    def __init__(self, model_name: str = "en_core_web_sm") -> None:
        nlp_engine = SpacyNlpEngine(
            models=[{"lang_code": "en", "model_name": model_name}]
        )
        nlp_engine.load()

        registry = RecognizerRegistry(supported_languages=["en"])
        registry.add_recognizer(IndiaPanRecognizer())
        registry.add_recognizer(IndiaAadhaarRecognizer())
        registry.add_recognizer(IndiaPhoneRecognizer())
        registry.add_recognizer(IndiaAddressRecognizer())
        registry.add_recognizer(EmailRecognizer())
        registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))

        self._analyzer = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=["en"],
        )

    def detect(
        self,
        text: str,
        score_threshold: float = 0.4,
        entities: Sequence[str] | None = None,
    ) -> list[DetectedEntity]:
        """Detect PII entities in text and return deterministic span metadata."""
        if isinstance(score_threshold, bool) or not isinstance(
            score_threshold, (int, float)
        ):
            raise ValueError("score_threshold must be a finite number in [0.0, 1.0]")

        if not math.isfinite(score_threshold) or not (0.0 <= score_threshold <= 1.0):
            raise ValueError("score_threshold must be between 0.0 and 1.0")

        if not text or not text.strip():
            return []

        target_entities = self._resolve_entities(entities)
        if not target_entities:
            return []

        results = self._analyzer.analyze(
            text=text,
            language="en",
            entities=target_entities,
            score_threshold=float(score_threshold),
        )

        detected = [
            DetectedEntity(
                entity_type=r.entity_type,
                start=r.start,
                end=r.end,
                score=float(r.score),
            )
            for r in results
        ]
        detected.sort(key=lambda item: (item.start, item.end, -item.score, item.entity_type))
        return detected

    @staticmethod
    def _resolve_entities(entities: Sequence[str] | None) -> list[str]:
        if entities is None:
            return list(SUPPORTED_ENTITIES)

        resolved: list[str] = []
        seen: set[str] = set()
        for entity in entities:
            if entity not in _SUPPORTED_ENTITY_SET:
                raise ValueError(f"Unsupported entity type: {entity}")
            if entity not in seen:
                seen.add(entity)
                resolved.append(entity)
        return resolved
