import pytest
from proxy.guards.egress_dlp_redaction_guard import EgressDLPRedactionGuard


def test_egress_dlp_scrubs_postgres_and_bearer():
    guard = EgressDLPRedactionGuard()
    raw = "Connect via postgresql://admin:secret@db.internal:5432/prod with Bearer eyJhbGciOiJIUzI1NiJ9"
    res = guard.scrub_egress(raw)
    assert res.is_clean is False
    assert "POSTGRES_URI" in res.redacted_categories
    assert "BEARER_TOKEN" in res.redacted_categories
    assert "[REDACTED_POSTGRES_URI]" in res.redacted_text