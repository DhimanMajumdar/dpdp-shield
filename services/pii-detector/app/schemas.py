import math
from typing import Literal

from pydantic import BaseModel, Field, field_validator

SupportedEntity = Literal[
    "IN_PAN",
    "IN_AADHAAR",
    "IN_PHONE",
    "IN_ADDRESS",
    "EMAIL_ADDRESS",
    "PERSON",
]


class _TextAnalysisRequest(BaseModel):
    """Shared validated request payload for detection and masking."""

    text: str = Field(..., min_length=1, max_length=50_000)
    score_threshold: float = Field(
        default=0.4,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
    )
    entities: list[SupportedEntity] | None = None

    @field_validator("text")
    @classmethod
    def text_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty or whitespace-only")
        return value

    @field_validator("score_threshold", mode="before")
    @classmethod
    def score_threshold_must_not_be_bool(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("score_threshold must be a number, not a boolean")
        return value

    @field_validator("score_threshold")
    @classmethod
    def score_threshold_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("score_threshold must be finite")
        return value


class DetectRequest(_TextAnalysisRequest):
    """Request payload for PII detection."""


class DetectedEntityResponse(BaseModel):
    """Metadata for a single detected PII span without raw text."""

    entity_type: str
    start: int
    end: int
    score: float


class DetectResponse(BaseModel):
    """Response payload containing detected entity metadata."""

    entities: list[DetectedEntityResponse]


class MaskRequest(_TextAnalysisRequest):
    """Request payload for PII masking."""


class MaskedEntityResponse(BaseModel):
    """Metadata for a single masked PII span without raw text."""

    entity_type: str
    start: int
    end: int
    score: float
    placeholder: str


class MaskResponse(BaseModel):
    """Response payload containing masked text and non-identifying metadata."""

    masked_text: str
    entities: list[MaskedEntityResponse]
    entity_counts: dict[str, int]
