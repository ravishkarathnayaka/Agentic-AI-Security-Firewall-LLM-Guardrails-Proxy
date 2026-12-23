# Architecture Specification: Vector DB Document ACLs, Code Interpreter Isolation & CI/CD PR Defense (v4.9)

## Overview
Enforces zero-trust boundaries across RAG retrieval, sandboxed code execution, and autonomous software-engineering pull requests.

## Controls
1. **Document-Level Vector ACLs**: Every retrieved chunk must satisfy both `tenant_id` equality and caller `acl_groups` intersection before entering LLM context.
2. **Code Interpreter Isolation**: Blocks `socket.socket`, `requests`, `curl`, `/proc/self/environ`, and reverse shells inside agent-generated code snippets.
3. **CI/CD PR Poisoning Shield**: Detects GitHub Actions `${{ github.event.* }}` expression injections, `permissions: write-all`, and CI secret curl exfiltration.