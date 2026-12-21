import re

from presidio_analyzer import Pattern, PatternRecognizer

# Aadhaar numbers are 12 digits, never starting with 0 or 1,
# optionally grouped as 4-4-4 with spaces or hyphens.
_AADHAAR_PATTERN = r"\b[2-9][0-9]{3}(?:[\s-]?[0-9]{4}){2}\b"

# Verhoeff algorithm tables for 12-digit format-consistency validation.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_verhoeff(number: str) -> bool:
    """Return True if a digit string passes the Verhoeff checksum.

    This is a format-consistency check only and does not prove an
    identifier is a genuine issued Aadhaar number.
    """
    if not number.isdigit():
        return False

    checksum = 0
    for idx, ch in enumerate(reversed(number)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


class IndiaAadhaarRecognizer(PatternRecognizer):
    """Presidio recognizer for 12-digit Indian Aadhaar format with Verhoeff check."""

    PATTERNS = [
        Pattern(
            name="in_aadhaar_pattern",
            regex=_AADHAAR_PATTERN,
            score=0.6,
        ),
    ]

    CONTEXT = [
        "aadhaar",
        "aadhar",
        "uidai",
        "uid",
        "enrolment",
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_AADHAAR",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Validate 12-digit structure and Verhoeff checksum consistency.

        Returns None on valid format so Presidio's context enhancer can
        boost confidence above the base score, and False on invalid input.
        """
        digits = re.sub(r"[\s-]", "", pattern_text)
        if len(digits) != 12 or digits[0] in ("0", "1"):
            return False
        if not is_valid_verhoeff(digits):
            return False
        return None
