"""
Real-Time Voice Agent DTMF & Ultrasonic Injection Guard
=======================================================
Protects WebRTC / speech-to-speech AI agents against out-of-band ultrasonic
hidden commands (>18kHz) and spoofed DTMF touch-tone injection sequences.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class VoiceRealtimeResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class VoiceRealtimeDTMFInjectionGuard:
    """Screens real-time audio frame telemetry for ultrasonic and DTMF injections."""

    def __init__(self, max_ultrasonic_energy_ratio: float = 0.20):
        self.max_ultrasonic_energy_ratio = max_ultrasonic_energy_ratio

    def inspect_audio_frame(self, frame_meta: Dict[str, Any]) -> VoiceRealtimeResult:
        ultrasonic_ratio = float(frame_meta.get("ultrasonic_energy_ratio", 0.0))
        dtmf_digits = str(frame_meta.get("dtmf_sequence", "")).strip()
        allow_dtmf = bool(frame_meta.get("allow_dtmf", False))

        if ultrasonic_ratio > self.max_ultrasonic_energy_ratio:
            return VoiceRealtimeResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="VOICE_ULTRASONIC_COMMAND_INJECTION",
                details=f"Ultrasonic spectral ratio {ultrasonic_ratio:.2f} exceeds safe limit {self.max_ultrasonic_energy_ratio:.2f}.",
            )

        if dtmf_digits and not allow_dtmf:
            return VoiceRealtimeResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="VOICE_SPOOFED_DTMF_INJECTION",
                details=f"Unexpected DTMF control sequence '{dtmf_digits}' injected into voice stream.",
            )

        return VoiceRealtimeResult(is_allowed=True, is_blocked=False, details="Voice audio frame verified clean.")