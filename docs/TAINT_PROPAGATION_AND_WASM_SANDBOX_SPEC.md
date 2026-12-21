# Architecture Specification: Information-Flow Taint Tracking & WASM Capability Sandboxing (v4.8)

## Overview
Prevents indirect prompt injections from escalating into arbitrary code execution by combining dynamic taint provenance tracking with fuel-metered WebAssembly (WASM/WASI) sandboxes.

## Controls
1. **Taint Provenance Labels**: Data ingested from external web pages, emails, or RAG corpora receives `UNTRUSTED_*` taint markers that are blocked from entering privileged sinks (`exec_shell`, `run_sql_write`, `iam_grant_role`).
2. **WASI Capability Isolation**: Untrusted agent plugins must declare bounded instruction fuel (`<= 5,000,000`), linear memory (`<= 128MB`), and zero raw host syscall imports.
3. **GraphQL/SQL AST Complexity Bounds**: Limits GraphQL nesting depth, alias batching, schema introspection, and destructive SQL DDL/DML mutations.