# Architecture Specification: AP2 Payment Mandates & MCP HITL Cryptographic Consent

## Overview
Secures autonomous financial transactions and destructive infrastructure tool calls using cryptographically signed human authorization primitives.

## Controls
- **AP2 Spend Mandates**: Autonomous commerce actions must carry an HMAC-SHA256 user mandate binding `(mandate_id, max_amount, currency, merchant)`.
- **MCP HITL Elicitation**: High-impact MCP actions (`delete_cluster`, `rotate_root_key`, `wire_payout`, `export_pii_bulk`) reject auto-approval flags and require a verified single-use consent token.
- **Zero-Trust Webhook Egress**: Outbound webhook notifications enforce HTTPS host allowlists, HMAC signatures, and non-reusable replay nonces.