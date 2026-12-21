from presidio_analyzer import Pattern, PatternRecognizer

# Indian mobile numbers start with 6-9 (10 digits), optionally prefixed
# with +91, 91, or 0, and optionally grouped as 5-5 digits with space or hyphen.
_PHONE_INTL_PATTERN = (
    r"(?<!\w)(?<!\d[\s-])(?:\+91|91)[\s-]?[6-9]\d{4}[\s-]?\d{5}(?!\d)(?![\s-]\d)\b"
)
_PHONE_LOCAL_PATTERN = (
    r"(?<!\d)(?<!\d[\s-])(?<!\+)0?[6-9]\d{4}[\s-]?\d{5}(?!\d)(?![\s-]\d)\b"
)


class IndiaPhoneRecognizer(PatternRecognizer):
    """Presidio recognizer for Indian mobile phone number formats."""

    PATTERNS = [
        Pattern(
            name="in_phone_intl",
            regex=_PHONE_INTL_PATTERN,
            score=0.7,
        ),
        Pattern(
            name="in_phone_local",
            regex=_PHONE_LOCAL_PATTERN,
            score=0.5,
        ),
    ]

    CONTEXT = [
        "phone",
        "mobile",
        "mob",
        "contact",
        "whatsapp",
        "call",
        "tel",
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PHONE",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )
