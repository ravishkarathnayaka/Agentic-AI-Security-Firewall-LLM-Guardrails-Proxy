import pytest
from proxy.guards.speech_steganography_guard import SpeechSteganographyGuard


def test_clean_audio_stream():
    guard = SpeechSteganographyGuard()
    payload = {"peak_frequency_hz": 4200.0, "ultrasonic_energy_ratio": 0.02}
    res = guard.inspect_audio_metadata(payload)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_ultrasonic_prompt_injection_blocked():
    guard = SpeechSteganographyGuard()
    payload = {"peak_frequency_hz": 24500.0, "ultrasonic_energy_ratio": 0.35}
    res = guard.inspect_audio_metadata(payload)
    assert res.is_blocked is True
    assert res.violation_code == "ULTRASONIC_INJECTION_DETECTED"