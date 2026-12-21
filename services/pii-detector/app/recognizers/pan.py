import re

from presidio_analyzer import Pattern, PatternRecognizer

# Valid 4th-character entity-type codes in an Indian PAN:
# P=Individual, C=Company, H=HUF, A=AOP, B=BOI, G=Government,
# J=Artificial Juridical Person, L=Local Authority, F=Firm/LLP, T=Trust.
_PAN_PATTERN = r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b"


class IndiaPanRecognizer(PatternRecognizer):
    """Presidio recognizer for Indian Permanent Account Number (PAN) format."""

    PATTERNS = [
        Pattern(
            name="in_pan_pattern",
            regex=_PAN_PATTERN,
            score=0.55,
        ),
    ]

    CONTEXT = [
        "pan",
        "pan card",
        "permanent account number",
        "income tax",
        "tax id",
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PAN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            global_regex_flags=re.MULTILINE,
        )
