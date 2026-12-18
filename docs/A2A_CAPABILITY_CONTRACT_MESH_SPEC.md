# Architecture Specification: A2A Capability Contracts & OAuth Scope Attenuation

## Overview
Establishes cryptographically attested Agent-to-Agent (A2A) task delegation with strict least-privilege OAuth2 scope downgrade and multi-hop cycle detection.

## Invariants
- **Signed Leases**: Every A2A contract carries an HMAC-SHA256 signature over `(contract_id, issuer, target, capability, expires_at)`.
- **Monotonic Attenuation**: Delegated child token scopes must satisfy `child_scopes <= parent_scopes` with wildcard admin scopes denied.
- **Acyclic Call Graphs**: The `A2AMeshTraceAggregator` evaluates DFS reachability across active trace hops to block recursive delegation cycles.