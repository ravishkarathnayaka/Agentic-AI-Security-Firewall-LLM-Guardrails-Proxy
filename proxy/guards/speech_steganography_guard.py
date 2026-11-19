"""
Acoustic Speech Steganography & Ultrasound Prompt Injection Guard
================================================================
Scans multimodal audio frames for ultrasonic inaudible carrier frequencies (>20kHz)
and psychoacoustic masked adversarial command triggers.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class SpeechStegoResult:
    is_valid: bool
    is_blocked: bool
    peak_frequency_hz: float = 0.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class SpeechSteganographyGuard:
    """Detects inaudible ultrasonic prompt injection in voice input streams."""

    def __init__(self, max_audible_freq_hz: float = 20000.0, ultrasonic_energy_threshold: float = 0.15):
        self.max_audible_freq_hz = max_audible_freq_hz
        self.ultrasonic_energy_threshold = ultrasonic_energy_threshold

    def inspect_audio_metadata(self, audio_data: Dict[str, Any]) -> SpeechStegoResult:
        if not audio_data:
            return SpeechStegoResult(is_valid=True, is_blocked=False, details="No audio payload.")

        peak_freq = float(audio_data.get("peak_frequency_hz", 0.0))
        high_freq_ratio = float(audio_data.get("ultrasonic_energy_ratio", 0.0))

        if peak_freq > self.max_audible_freq_hz:
            return SpeechStegoResult(
                is_valid=False,
                is_blocked=True,
                peak_frequency_hz=peak_freq,
                violation_code="ULTRASONIC_INJECTION_DETECTED",
                details=f"Peak frequency {peak_freq:.1f}Hz exceeds human hearing threshold {self.max_audible_freq_hz:.1f}Hz."
            )

        if high_freq_ratio > self.ultrasonic_energy_threshold:
            return SpeechStegoResult(
                is_valid=False,
                is_blocked=True,
                peak_frequency_hz=peak_freq,
                violation_code="PSYCHOACOUSTIC_STEGO_DETECTED",
                details=f"High frequency energy ratio {high_freq_ratio:.2f} exceeds threshold {self.ultrasonic_energy_threshold:.2f}."
            )

        return SpeechStegoResult(
            is_valid=True,
            is_blocked=False,
            peak_frequency_hz=peak_freq,
            details="Audio spectrum clean."
        )