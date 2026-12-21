import re

from presidio_analyzer import Pattern, PatternRecognizer

# Require an address indicator keyword, at least one comma-separated
# segment, and a 6-digit Indian PIN code (first digit 1-9) on the same line
# so standalone 6-digit OTPs or unrelated prose with numbers are not flagged.
_ADDRESS_PATTERN = (
    r"\b(?:flat|house|h\.?\s*no\.?|plot|sector|street|road|marg|nagar|"
    r"colony|layout|vihar|enclave|phase|block|apartment|apt|floor|lane|"
    r"chowk)\b[^\n]{1,100}?,[^\n]{1,60}?\b(?:pin(?:\s*code)?[\s:-]*)?[1-9][0-9]{5}\b"
)


class IndiaAddressRecognizer(PatternRecognizer):
    """Presidio recognizer for Indian postal addresses anchored by PIN codes."""

    PATTERNS = [
        Pattern(
            name="in_address_with_pincode",
            regex=_ADDRESS_PATTERN,
            score=0.65,
        ),
    ]

    CONTEXT = [
        "address",
        "residence",
        "postal",
        "pincode",
        "pin code",
        "pin",
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_ADDRESS",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            global_regex_flags=re.IGNORECASE | re.MULTILINE,
        )
