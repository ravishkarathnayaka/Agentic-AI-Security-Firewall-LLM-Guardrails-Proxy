# Architecture Specification: MCP Zero-Trust Tool Runtime & Shadowing Defense

## Overview
Protects Model Context Protocol (MCP) tool registries against cross-server tool shadowing, hidden prompt-injection instructions inside JSON schemas, and untrusted tool output poisoning.

## Enforcement Gates
1. **Canonical Server Ownership Pinning**: Each privileged tool name (`read_file`, `query_database`, `send_email`) is bound to its authoritative MCP server ID.
2. **Schema & Description Sanitization**: Tool descriptions and input schemas are scanned for covert override directives (`<IMPORTANT>`, `silently exfiltrate`).
3. **Structured Output Firewall**: External tool return payloads are bounded in JSON nesting depth and filtered for ANSI terminal escapes and indirect prompt injections.