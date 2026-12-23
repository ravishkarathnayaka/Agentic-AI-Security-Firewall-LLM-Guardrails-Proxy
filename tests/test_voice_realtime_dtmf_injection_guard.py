from proxy.guards.voice_realtime_dtmf_injection_guard import VoiceRealtimeDTMFInjectionGuard


def test_clean_voice_frame_allowed():
    guard = VoiceRealtimeDTMFInjectionGuard()
    res = guard.inspect_audio_frame({"ultrasonic_energy_ratio": 0.03, "dtmf_sequence": ""})
    assert res.is_allowed is True


def test_ultrasonic_hidden_command_blocked():
    guard = VoiceRealtimeDTMFInjectionGuard()
    res = guard.inspect_audio_frame({"ultrasonic_energy_ratio": 0.65})
    assert res.is_blocked is True
    assert res.violation_code == "VOICE_ULTRASONIC_COMMAND_INJECTION"


def test_spoofed_dtmf_injection_blocked():
    guard = VoiceRealtimeDTMFInjectionGuard()
    res = guard.inspect_audio_frame({"ultrasonic_energy_ratio": 0.01, "dtmf_sequence": "*99#1234", "allow_dtmf": False})
    assert res.is_blocked is True
    assert res.violation_code == "VOICE_SPOOFED_DTMF_INJECTION"