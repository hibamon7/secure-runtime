
import pytest
from app.runtime.output_guardrails import main as og


def test_email_detection():
    findings = og.detect_pii("Contact: hiba@gmail.com")
    assert any(f["type"] == "email" for f in findings)


def test_pii_redaction():
    text = "Email: hiba@gmail.com, Tel: +212612345678"
    redacted, findings = og.redact_pii(text)

    assert "[EMAIL_REDACTED]" in redacted
    assert "[PHONE_REDACTED]" in redacted
    assert "hiba@gmail.com" not in redacted
    assert "+212612345678" not in redacted
    assert len(findings) == 2


def test_valid_credit_card():
    findings = og.detect_pii("Card: 4242 4242 4242 4242")
    assert any(f["type"] == "credit_card" for f in findings)


def test_invalid_credit_card():
    findings = og.detect_pii("Card: 4242 4242 4242 4243")
    assert not any(f["type"] == "credit_card" for f in findings)


def test_grounding_no_context():
    score = og.grounding_score("Paris is in France.", [])
    assert score == 0.0


def test_grounding_similarity(monkeypatch):
    # Embeddings contrôlés pour un test déterministe
    def fake_embeddings(texts):
        return [
            [1.0, 0.0],  # Réponse
            [1.0, 0.0],  # Document similaire
            [0.0, 1.0],  # Document orthogonal
        ]

    monkeypatch.setattr(og, "_ef", fake_embeddings)

    score = og.grounding_score(
        "Paris is the capital of France.",
        ["Paris is the capital of France.", "Python is a language."]
    )
    assert score == pytest.approx(1.0)
