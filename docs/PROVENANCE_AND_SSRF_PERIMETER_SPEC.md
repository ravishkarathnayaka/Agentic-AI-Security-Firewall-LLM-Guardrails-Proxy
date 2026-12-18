# Architecture Specification: Cryptographic Provenance, Citation Grounding & SSRF Perimeter

## Overview
Secures agent outbound actions and completions by enforcing strict egress URL validation, canonical filesystem chroots, grounded RAG citations, and HMAC-SHA256 output provenance watermarks.

## Controls
- **Egress SSRF Shield**: Rejects RFC1918 private IPs, cloud IMDS metadata (`169.254.169.254`), `.internal`/`.local` suffixes, and decimal/hex/octal obfuscated IP literals.
- **Citation Grounding**: Verifies `[DOC-*]` / `[CHUNK-*]` tags in model responses against retrieved context identifiers.
- **Provenance Watermarking**: Attaches `agprov-v47:<hmac24>` tags to sanitized completions for tamper-evident downstream handoffs.