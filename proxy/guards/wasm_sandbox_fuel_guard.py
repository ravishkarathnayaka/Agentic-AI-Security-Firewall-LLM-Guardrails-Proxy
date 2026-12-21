"""
WebAssembly (WASM) Sandbox Capability & Fuel Guard
==================================================
Enforces deterministic WASI capability boundaries, linear memory ceilings,
and instruction fuel budgets for untrusted agent code-execution plugins.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class WASMSandboxResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    denied_imports: List[str] = field(default_factory=list)
    details: str = ""


class WASMSandboxFuelGuard:
    """Validates WASI import capabilities, memory pages, and fuel allocations."""

    FORBIDDEN_WASI_IMPORTS: Set[str] = {
        "wasi_snapshot_preview1:sock_open",
        "wasi_snapshot_preview1:proc_exec",
        "wasi_snapshot_preview1:path_symlink",
        "env:host_raw_syscall",
    }

    def __init__(self, max_fuel_units: int = 5_000_000, max_memory_mb: int = 128):
        self.max_fuel_units = max_fuel_units
        self.max_memory_mb = max_memory_mb

    def inspect_execution_manifest(self, manifest: Dict[str, Any]) -> WASMSandboxResult:
        requested_fuel = int(manifest.get("fuel_budget", 0))
        requested_mem = int(manifest.get("memory_limit_mb", 0))
        imports = [str(i) for i in (manifest.get("wasi_imports", []) or [])]

        if requested_fuel <= 0 or requested_fuel > self.max_fuel_units:
            return WASMSandboxResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="WASM_FUEL_BUDGET_EXCEEDED",
                details=f"Requested WASM fuel {requested_fuel} outside safe range (1..{self.max_fuel_units}).",
            )

        if requested_mem <= 0 or requested_mem > self.max_memory_mb:
            return WASMSandboxResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="WASM_MEMORY_LIMIT_EXCEEDED",
                details=f"Requested WASM memory {requested_mem}MB exceeds ceiling {self.max_memory_mb}MB.",
            )

        denied = [imp for imp in imports if imp in self.FORBIDDEN_WASI_IMPORTS]
        if denied:
            return WASMSandboxResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="WASM_FORBIDDEN_HOST_IMPORT",
                denied_imports=denied,
                details=f"WASM module requested forbidden host capabilities: {denied}.",
            )

        return WASMSandboxResult(
            is_allowed=True,
            is_blocked=False,
            details="WASM sandbox manifest verified within capability and fuel limits.",
        )