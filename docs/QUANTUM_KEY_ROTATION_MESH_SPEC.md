# Architecture Specification: Quantum-Resilient ML-DSA Key Rotation Mesh

## Overview
Defines automated epoch-bounded post-quantum signing key rotation across inter-agent communication links using NIST FIPS 204 (`ML-DSA-65`, `ML-DSA-87`) and FIPS 205 (`SLH-DSA`).

## Epoch Window
A signature envelope carrying epoch $E$ is accepted if and only if:
$$|E_{\text{current}} - E| \le \Delta_{\text{skew}}$$
and its key identifier is absent from the real-time revocation set.