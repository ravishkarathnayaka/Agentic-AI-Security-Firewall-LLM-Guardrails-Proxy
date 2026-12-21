# Architecture Specification: SPIFFE SVID Identity, HITL Step-Up & Sovereign Data Residency (v4.8)

## Overview
Establishes cryptographic workload identity, human-in-the-loop governance for high-blast-radius actions, and jurisdiction-locked LLM routing.

## Controls
1. **SPIFFE/SPIRE mTLS SVIDs**: Validates workload `spiffe://` trust domains, mTLS verification status, and short-lived certificate expiration.
2. **Model Weight-Hash Pinning**: Enforces SHA-256 weight digests per upstream model ID to eliminate shadow model swaps.
3. **HITL Step-Up Gates**: High-risk actions (`wire_transfer`, `delete_production_cluster`, `grant_org_admin`) require unexpired HMAC-SHA256 signed human approver tokens.
4. **Sovereign Geo-Fencing**: Keeps EU, UK, CH, and US-Gov payloads strictly inside approved sovereign inference regions and exports EU AI Act / NIST AI RMF evidence bundles.