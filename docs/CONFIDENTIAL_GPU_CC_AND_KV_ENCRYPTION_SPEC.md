# Architecture Specification: Confidential GPU CC Attestation & Encrypted KV-Cache

## Overview
Establishes hardware-rooted confidentiality for regulated LLM inference by combining NVIDIA Hopper/Blackwell Confidential Computing (CC) attestation verification with per-tenant AEAD-encrypted disaggregated KV-cache blocks.

## Enforcement Gates
1. **Golden RIM Pinning**: GPU firmware Reference Integrity Manifests (RIMs) are validated against signed production manifests with debug fuses verified disabled.
2. **SPDM Session Freshness**: Hardware quotes older than 300 seconds or lacking an authenticated SPDM transport channel are rejected.
3. **Zero-Plaintext KV-Cache**: Every KV-cache block transferred between prefill and decode nodes requires `AES-256-GCM` or `CHACHA20-POLY1305` under a tenant-scoped KMS key with strictly unique initialization vectors.