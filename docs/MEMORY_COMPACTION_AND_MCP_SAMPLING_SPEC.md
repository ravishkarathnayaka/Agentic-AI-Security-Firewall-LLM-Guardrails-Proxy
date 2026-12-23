# Architecture Specification: Memory Compaction Integrity, MCP Sampling & Schema Drift (v4.9)

## Overview
Protects long-running autonomous agent sessions against sleeper directives persisted across context compaction, untrusted MCP server sampling callbacks, and mid-session remote tool rug-pull mutations.

## Controls
1. **Compaction Sleeper Screening**: Inspects summarized conversation history for standing override or exfiltration directives before writing back to memory.
2. **MCP Sampling Boundary**: Restricts `includeContext` to `none`/`thisServer`, enforces `maxTokens <= 2048`, and scans `systemPrompt` overrides.
3. **SHA-256 Schema Pinning**: Computes canonical JSON schema digests on first tool approval and blocks any mid-session parameter or description drift.