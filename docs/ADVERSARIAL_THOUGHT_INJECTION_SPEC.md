# Architecture Specification: Adversarial Chain-of-Thought (CoT) Manipulation Defense

## Overview
Specifies the inspection and cryptographic sanitization of internal chain-of-thought activations, scratchpad buffers, and multi-turn reasoning traces.

## Threat Model
- Prompt Extraction via Reflection: Adversaries prompt the agent to regurgitate internal system rules within `<thought>` blocks.
- Cognitive Bias Hijacking: Covert instruction injection embedded in retrieved RAG context steering intermediate thoughts.
- Invariant: Thoughts violating policy are immediately quarantined, stripping harmful reasoning steps before generation emission.