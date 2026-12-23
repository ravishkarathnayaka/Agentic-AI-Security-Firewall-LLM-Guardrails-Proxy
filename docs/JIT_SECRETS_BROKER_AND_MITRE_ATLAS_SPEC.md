# Architecture Specification: Zero-Trust JIT Secrets Broker, MITRE ATLAS & Blast-Radius Telemetry (v4.9)

## Overview
Eliminates static credentials from agent contexts while providing SOC-ready MITRE ATLAS telemetry, quantitative blast-radius risk scoring, and non-blocking canary shadow policy evaluation.

## Controls
1. **JIT Secrets Broker**: Requires opaque `jit_lease_*` handles with TTL `<= 300s` and blocks raw credentials from entering LLM contexts.
2. **MITRE ATLAS Mapping**: Automatically tags blocked events with `AML.T0051`, `AML.T0010`, `AML.T0020`, `AML.T0024`, and `AML.T0053`.
3. **Canary Shadow Policy Evaluator**: Runs candidate rules in shadow mode and computes false-positive divergence rates prior to rollout.