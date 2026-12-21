from presidio_analyzer.context_aware_enhancers import LemmaContextAwareEnhancer
from presidio_analyzer.nlp_engine import SpacyNlpEngine
from presidio_analyzer.predefined_recognizers import EmailRecognizer, SpacyRecognizer

from app.recognizers import (
    IndiaAadhaarRecognizer,
    IndiaAddressRecognizer,
    IndiaPanRecognizer,
    IndiaPhoneRecognizer,
)
from app.recognizers.aadhaar import is_valid_verhoeff

# Hardcoded synthetic 12-digit test vectors that pass Verhoeff checksum
# consistency without using is_valid_verhoeff() to generate expected values.
# Passing Verhoeff only checks format consistency, not genuine Aadhaar issuance.
_VALID_AADHAAR_1 = "234567890124"
_VALID_AADHAAR_2 = "345678901238"
_INVALID_AADHAAR_1 = "234567890125"
_INVALID_AADHAAR_2 = "345678901239"

_NLP_ENGINE = SpacyNlpEngine(
    models=[{"lang_code": "en", "model_name": "en_core_web_sm"}]
)
_NLP_ENGINE.load()
_CONTEXT_ENHANCER = LemmaContextAwareEnhancer()


def _analyze_with_context(recognizer, text: str, entity: str):
    nlp_artifacts = _NLP_ENGINE.process_text(text, "en")
    results = recognizer.analyze(text=text, entities=[entity], nlp_artifacts=nlp_artifacts)
    return _CONTEXT_ENHANCER.enhance_using_context(
        text=text,
        raw_results=results,
        nlp_artifacts=nlp_artifacts,
        recognizers=[recognizer],
    )


class TestIndiaPanRecognizer:
    def test_detects_valid_synthetic_pan(self) -> None:
        recognizer = IndiaPanRecognizer()
        text = "Customer PAN is ABCPE1234F and firm PAN is AAACF9988K."
        results = recognizer.analyze(text=text, entities=["IN_PAN"])

        assert len(results) == 2
        assert [text[r.start : r.end] for r in results] == ["ABCPE1234F", "AAACF9988K"]

    def test_rejects_invalid_pan_formats_and_boundaries(self) -> None:
        recognizer = IndiaPanRecognizer()
        # 'D' is not a valid 4th-character PAN holder code; lowercase, wrong lengths,
        # and longer alphanumeric tokens must not match.
        text = (
            "Invalid: ABCDE1234F abcpe1234f ABCPE12345 ABCD12345F "
            "ABCPE1234FX XABCPE1234F ABCPE123456"
        )
        results = recognizer.analyze(text=text, entities=["IN_PAN"])

        assert results == []

    def test_contextual_confidence_boost(self) -> None:
        recognizer = IndiaPanRecognizer()
        plain = _analyze_with_context(recognizer, "Code ABCPE1234F.", "IN_PAN")
        with_ctx = _analyze_with_context(
            recognizer, "Permanent Account Number PAN is ABCPE1234F.", "IN_PAN"
        )

        assert len(plain) == 1 and len(with_ctx) == 1
        assert with_ctx[0].score > plain[0].score


class TestIndiaAadhaarRecognizer:
    def test_independent_verhoeff_vectors(self) -> None:
        # Standard published Verhoeff example ("236" -> check digit "3")
        assert is_valid_verhoeff("2363") is True
        assert is_valid_verhoeff("2364") is False
        # Independent 12-digit synthetic vectors
        assert is_valid_verhoeff(_VALID_AADHAAR_1) is True
        assert is_valid_verhoeff(_VALID_AADHAAR_2) is True
        assert is_valid_verhoeff(_INVALID_AADHAAR_1) is False
        assert is_valid_verhoeff(_INVALID_AADHAAR_2) is False

    def test_detects_valid_verhoeff_formats(self) -> None:
        recognizer = IndiaAadhaarRecognizer()
        spaced = f"{_VALID_AADHAAR_1[:4]} {_VALID_AADHAAR_1[4:8]} {_VALID_AADHAAR_1[8:]}"
        hyphenated = (
            f"{_VALID_AADHAAR_2[:4]}-{_VALID_AADHAAR_2[4:8]}-{_VALID_AADHAAR_2[8:]}"
        )
        text = f"Compact {_VALID_AADHAAR_1}, spaced {spaced}, hyphenated {hyphenated}."

        results = recognizer.analyze(text=text, entities=["IN_AADHAAR"])

        assert len(results) == 3
        assert all(r.entity_type == "IN_AADHAAR" for r in results)

    def test_rejects_invalid_checksum_and_leading_zero_or_one(self) -> None:
        recognizer = IndiaAadhaarRecognizer()
        text = (
            f"Bad checksum {_INVALID_AADHAAR_1}, {_INVALID_AADHAAR_2}, "
            "zero 012345678904, one 112345678908."
        )

        results = recognizer.analyze(text=text, entities=["IN_AADHAAR"])

        assert results == []

    def test_contextual_confidence_boost(self) -> None:
        recognizer = IndiaAadhaarRecognizer()
        plain = _analyze_with_context(
            recognizer, f"ID {_VALID_AADHAAR_1}.", "IN_AADHAAR"
        )
        with_ctx = _analyze_with_context(
            recognizer, f"Aadhaar UIDAI number {_VALID_AADHAAR_1}.", "IN_AADHAAR"
        )

        assert len(plain) == 1 and len(with_ctx) == 1
        assert with_ctx[0].score > plain[0].score


class TestIndiaPhoneRecognizer:
    def test_detects_indian_mobile_formats(self) -> None:
        recognizer = IndiaPhoneRecognizer()
        text = (
            "Numbers: +91 98765 43210, 91-9876543210, "
            "09876543210, and 98765 43210."
        )
        results = recognizer.analyze(text=text, entities=["IN_PHONE"])

        assert len(results) == 4
        assert [text[r.start : r.end] for r in results] == [
            "+91 98765 43210",
            "91-9876543210",
            "09876543210",
            "98765 43210",
        ]

    def test_rejects_invalid_boundaries_and_non_indian_codes(self) -> None:
        recognizer = IndiaPhoneRecognizer()
        text = (
            "Invalid: 5123456789, 1234567890, 987654321, "
            "98765432101, 1239876543210, 123 98765 43210, 98765 43210 456, "
            "123-9876543210, 9876543210-99, "
            "+1 415 555 0100, +44 7700 900077, +92 98765 43210, +44 9876543210."
        )
        results = recognizer.analyze(text=text, entities=["IN_PHONE"])

        assert results == []

    def test_contextual_confidence_boost(self) -> None:
        recognizer = IndiaPhoneRecognizer()
        plain = _analyze_with_context(recognizer, "Reach 9876543210.", "IN_PHONE")
        with_ctx = _analyze_with_context(
            recognizer, "Call mobile phone 9876543210.", "IN_PHONE"
        )

        assert len(plain) == 1 and len(with_ctx) == 1
        assert with_ctx[0].score > plain[0].score


class TestIndiaAddressRecognizer:
    def test_detects_indian_address_with_pincode(self) -> None:
        recognizer = IndiaAddressRecognizer()
        text = (
            "Deliver to Flat 402, MG Road, Indiranagar, Bengaluru 560038 or "
            "House No 12, Sector 14, Gurugram - 122001."
        )
        results = recognizer.analyze(text=text, entities=["IN_ADDRESS"])

        assert len(results) == 2
        assert "560038" in text[results[0].start : results[0].end]
        assert "122001" in text[results[1].start : results[1].end]

    def test_avoids_otp_and_unrelated_prose_false_positives(self) -> None:
        recognizer = IndiaAddressRecognizer()
        text = (
            "Your OTP is 560001. Order #110001 confirmed. "
            "The road repair cost was 150000 rupees. "
            "Phase 2 deployment had build 400001. "
            "Check the layout guide for ticket 560001."
        )
        results = recognizer.analyze(text=text, entities=["IN_ADDRESS"])

        assert results == []

    def test_contextual_confidence_boost(self) -> None:
        recognizer = IndiaAddressRecognizer()
        plain = _analyze_with_context(
            recognizer, "Flat 402, MG Road, Bengaluru 560038.", "IN_ADDRESS"
        )
        with_ctx = _analyze_with_context(
            recognizer,
            "Postal residence address: Flat 402, MG Road, Bengaluru 560038.",
            "IN_ADDRESS",
        )

        assert len(plain) == 1 and len(with_ctx) == 1
        assert with_ctx[0].score > plain[0].score


class TestBuiltinPresidioRecognizers:
    def test_builtin_email_recognizer(self) -> None:
        recognizer = EmailRecognizer()
        text = "Contact ananya.verma@example.in for details."
        results = recognizer.analyze(text=text, entities=["EMAIL_ADDRESS"])

        assert len(results) == 1
        assert text[results[0].start : results[0].end] == "ananya.verma@example.in"

    def test_builtin_spacy_person_with_synthetic_indian_names(self) -> None:
        # Limitation: en_core_web_sm is trained primarily on Western English corpora
        # and does not provide comprehensive Indian name detection (for example,
        # some Indian names may be missed or tagged as GPE/NORP).
        recognizer = SpacyRecognizer(supported_entities=["PERSON"])
        text = "Ananya Sharma and Priya Nair met in Mumbai."
        nlp_artifacts = _NLP_ENGINE.process_text(text, "en")
        results = recognizer.analyze(
            text=text, entities=["PERSON"], nlp_artifacts=nlp_artifacts
        )

        detected = [text[r.start : r.end] for r in results]
        assert "Priya Nair" in detected
