# Architecture Specification: Confidential Compute & Hardware TEE Remote Attestation

## Executive Summary
This document specifies the integration of Confidential Computing environments (Intel SGX, AMD SEV-SNP, and AWS Nitro Enclaves) within the Agentic AI Security Firewall & LLM Guardrails Proxy.

## Threat Model & Objectives
- **Adversary Capability**: Root access on host hypervisor, memory scraping, unauthorized container mutation.
- **Security Objective**: Guarantee that LLM prompt inspection, cryptographic key encapsulation, and capability token validation take place exclusively inside hardware-isolated memory enclaves.

## Attestation Protocol
1. Enclave generates cryptographic quote including MRSIGNER, MRENCLAVE, and Platform Configuration Registers (PCRs).
2. Remote Attestation Guard validates quote against manufacturer root certificate authorities (Intel PKI, AMD ARK/ASK, AWS ACM).
3. If quote is valid and fresh (< 300s), session keys are derived using quantum-resistant ML-KEM-1024 parameters.