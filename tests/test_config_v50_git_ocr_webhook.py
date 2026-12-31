from proxy.config import get_settings


def test_v50_git_ocr_webhook_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENTIC_GIT_COMMIT_SIGNING_GUARD is True
    assert settings.ENABLE_MULTIMODAL_OCR_STEGANOGRAPHY_GUARD is True
    assert settings.ENABLE_ZERO_TRUST_WEBHOOK_EGRESS_GUARD is True