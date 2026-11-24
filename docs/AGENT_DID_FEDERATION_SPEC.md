# Architecture Specification: Decentralized Identity (DID) & Agentic Federation

## Overview
Establishes zero-trust identity proofs across heterogeneous agent clusters using W3C DID specifications (`did:key`, `did:ion`).

## Attestation Flow
1. Autonomous agent signs tool execution intent using private key associated with its DID document.
2. Guard verifies signature validity, revocation registry status, and capability assertions.
3. Untrusted or forged DIDs are quarantined and reported via STIX 2.1 observables.