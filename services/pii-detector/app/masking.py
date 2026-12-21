from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
import math

from app.engine import SUPPORTED_ENTITIES, DetectedEntity, DetectionEngine

_SUPPORTED_ENTITY_SET = frozenset(SUPPORTED_ENTITIES)


@dataclass(frozen=True)
class MaskedEntity:
    """Metadata for a single masked PII span without raw text."""

    entity_type: str
    start: int
    end: int
    score: float
    placeholder: str


@dataclass(frozen=True)
class MaskingResult:
    """Sanitized text and non-identifying masking metadata."""

    masked_text: str
    entities: list[MaskedEntity]
    entity_counts: dict[str, int]


def _spans_overlap(a: DetectedEntity, b: DetectedEntity) -> bool:
    """Return True if two half-open spans [start, end) overlap."""
    return a.start < b.end and b.start < a.end


def _validate_entity_span(entity: DetectedEntity, text_length: int) -> None:
    if entity.entity_type not in _SUPPORTED_ENTITY_SET:
        raise ValueError(f"Unsupported entity type: {entity.entity_type}")
    if (
        isinstance(entity.score, bool)
        or not isinstance(entity.score, (int, float))
        or not math.isfinite(entity.score)
        or not (0.0 <= entity.score <= 1.0)
    ):
        raise ValueError("Entity score must be a finite number in [0.0, 1.0]")
    if (
        isinstance(entity.start, bool)
        or isinstance(entity.end, bool)
        or not isinstance(entity.start, int)
        or not isinstance(entity.end, int)
    ):
        raise ValueError("Span offsets must be integers")
    if entity.start < 0 or entity.end > text_length or entity.start >= entity.end:
        raise ValueError("Span offsets are out of range or inverted")


def apply_masks(text: str, entities: Sequence[DetectedEntity]) -> MaskingResult:
    """Resolve overlapping spans deterministically and replace PII with placeholders."""
    if not entities:
        return MaskingResult(masked_text=text, entities=[], entity_counts={})

    text_length = len(text)
    for entity in entities:
        _validate_entity_span(entity, text_length)

    # Priority: higher score, longer span, earlier start, entity_type.
    prioritized = sorted(
        entities,
        key=lambda item: (
            -float(item.score),
            -(item.end - item.start),
            item.start,
            item.entity_type,
        ),
    )

    selected: list[DetectedEntity] = []
    for candidate in prioritized:
        if any(_spans_overlap(candidate, kept) for kept in selected):
            continue
        selected.append(candidate)

    selected.sort(key=lambda item: (item.start, item.end, item.entity_type))

    parts: list[str] = []
    cursor = 0
    masked_entities: list[MaskedEntity] = []

    for item in selected:
        if item.start > cursor:
            parts.append(text[cursor : item.start])
        placeholder = f"<{item.entity_type}>"
        parts.append(placeholder)
        cursor = item.end
        masked_entities.append(
            MaskedEntity(
                entity_type=item.entity_type,
                start=item.start,
                end=item.end,
                score=float(item.score),
                placeholder=placeholder,
            )
        )

    if cursor < text_length:
        parts.append(text[cursor:])

    counts = dict(Counter(item.entity_type for item in masked_entities))
    return MaskingResult(
        masked_text="".join(parts),
        entities=masked_entities,
        entity_counts=counts,
    )


class MaskingEngine:
    """Reusable PII masking engine backed by DetectionEngine."""

    def __init__(self, detection_engine: DetectionEngine) -> None:
        self._detection_engine = detection_engine

    def mask(
        self,
        text: str,
        score_threshold: float = 0.4,
        entities: Sequence[str] | None = None,
    ) -> MaskingResult:
        """Detect PII in text and replace selected spans with irreversible placeholders."""
        detected = self._detection_engine.detect(
            text=text,
            score_threshold=score_threshold,
            entities=entities,
        )
        return apply_masks(text, detected)
