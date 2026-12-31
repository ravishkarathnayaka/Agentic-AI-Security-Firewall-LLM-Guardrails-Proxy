"""Proxy configuration module for Agentic AI Security Firewall & Guardrails Proxy."""

import os
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ProxySettings(BaseSettings):
    """Configuration settings for LLM Security Guardrails Proxy."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Upstream LLM Target
    UPSTREAM_LLM_URL: str = Field(
        default="http://mock-llm",
        description="URL for upstream LLM (http://mock-llm for built-in zero-cost mock, http://localhost:8081, or Ollama)"
    )
    UPSTREAM_API_KEY: str = Field(
        default="mock-llm-key",
        description="Optional API key for upstream LLM"
    )
    REQUEST_TIMEOUT_SECONDS: float = Field(
        default=60.0,
        description="Timeout for upstream LLM requests in seconds"
    )

    # Server settings
    PROXY_HOST: str = Field(default="0.0.0.0", description="Proxy listen host")
    PROXY_PORT: int = Field(default=8080, description="Proxy listen port")
    LOG_LEVEL: str = Field(default="INFO", description="Logging level")
    AUDIT_LOG_FILE: str = Field(
        default="audit_logs.jsonl",
        description="Path to append structured JSON audit logs"
    )

    # Guard Switches
    ENABLE_PROMPT_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable multi-layered prompt injection and jailbreak detector"
    )
    ENABLE_PII_SANITIZER: bool = Field(
        default=True,
        description="Enable inbound PII detection and redaction"
    )
    ENABLE_SYSTEM_PROMPT_GUARD: bool = Field(
        default=True,
        description="Enable canary tracking and system prompt extraction guard"
    )
    ENABLE_OUTPUT_SANITIZER: bool = Field(
        default=True,
        description="Enable outbound credential leakage and shell command sanitizer"
    )
    ENABLE_TOOL_CALL_VALIDATOR: bool = Field(
        default=True,
        description="Enable agentic tool call argument validator (SSRF & path traversal)"
    )
    ENABLE_HOMOGLYPH_GUARD: bool = Field(
        default=True,
        description="Enable homoglyph spoofing and leetspeak deobfuscation detector"
    )
    ENABLE_ENTROPY_SCANNER: bool = Field(
        default=True,
        description="Enable Shannon entropy secret scanner for output leakage defense"
    )
    ENABLE_ANOMALY_GUARD: bool = Field(
        default=True,
        description="Enable structural anomaly and glitch token repetition detector"
    )
    ENABLE_MULTILINGUAL_GUARD: bool = Field(
        default=True,
        description="Enable multilingual jailbreak and translation evasion detector"
    )
    ENABLE_MCP_VALIDATOR: bool = Field(
        default=True,
        description="Enable Model Context Protocol (MCP) tool execution validator"
    )
    ENABLE_SQL_GUARD: bool = Field(
        default=True,
        description="Enable SQL and NoSQL injection detector for agentic tools"
    )
    ENABLE_AST_SANDBOX_GUARD: bool = Field(
        default=True,
        description="Enable AST code sandbox policy inspector for generated code"
    )
    ENABLE_DIFFERENTIAL_LEAK_GUARD: bool = Field(
        default=True,
        description="Enable differential n-gram system prompt leakage detector"
    )
    ENABLE_HALLUCINATION_GUARD: bool = Field(
        default=False,
        description="Enable RAG hallucination and citation grounding verifier"
    )
    ENABLE_TOKEN_PADDING_GUARD: bool = Field(
        default=True,
        description="Enable token padding and delimiter evasion guard"
    )
    ENABLE_WATERMARK_GUARD: bool = Field(
        default=True,
        description="Enable sensitive document watermark and classification detector"
    )
    ENABLE_NETWORK_PERIMETER_GUARD: bool = Field(
        default=True,
        description="Enable CIDR subnet blocklist and network perimeter guard"
    )
    ENABLE_NESTED_UNPACK_GUARD: bool = Field(
        default=True,
        description="Enable recursive multi-tier decoding and unpack guard"
    )
    ENABLE_STRUCTURED_OUTPUT_ENFORCER: bool = Field(
        default=True,
        description="Enable structured output and outbound JSON schema enforcer"
    )
    ENABLE_GOAL_DRIFT_DETECTOR: bool = Field(
        default=True,
        description="Enable agent goal drift and roleplay hijacking detector"
    )
    ENABLE_SYNTHETIC_PII: bool = Field(
        default=False,
        description="Enable synthetic format-preserving PII replacement engine"
    )
    ENABLE_PHONETIC_LEET_GUARD: bool = Field(
        default=True,
        description="Enable phonetic and multi-character leetspeak deobfuscator"
    )
    ENABLE_COMMAND_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable agent tool command injection and chaining guard"
    )
    ENABLE_TOKEN_SMUGGLING_GUARD: bool = Field(
        default=True,
        description="Enable token smuggling and zero-width steganography guard"
    )
    ENABLE_RECURSION_BUDGET_GUARD: bool = Field(
        default=True,
        description="Enable agent tool recursion depth and budget quota guard"
    )
    ENABLE_CONTEXT_EXFILTRATION_GUARD: bool = Field(
        default=True,
        description="Enable context exfiltration and covert markdown channel guard"
    )
    ENABLE_TOOL_PARAM_ENFORCER: bool = Field(
        default=True,
        description="Enable agent tool parameter type and semantic bounds enforcer"
    )
    ENABLE_MEMORY_POISONING_GUARD: bool = Field(
        default=True,
        description="Enable agent persistent memory poisoning and context corruption guard"
    )
    ENABLE_SEMANTIC_LOOP_BREAKER: bool = Field(
        default=True,
        description="Enable semantic loop and agent reasoning deadlock breaker"
    )
    ENABLE_CANARY_SCRUBBER: bool = Field(
        default=False,
        description="Enable active canary redaction and dynamic leak scrubber"
    )
    ENABLE_AGENT_TOOL_RBAC_GUARD: bool = Field(
        default=True,
        description="Enable agent tool role-based access control and privilege scoping"
    )
    ENABLE_BIDI_OVERRIDE_GUARD: bool = Field(
        default=True,
        description="Enable Unicode bidirectional override and visual spoofing detector"
    )
    ENABLE_DESERIALIZATION_GUARD: bool = Field(
        default=True,
        description="Enable insecure deserialization and polyglot gadget guard"
    )
    ENABLE_CONTEXT_BOMB_GUARD: bool = Field(
        default=True,
        description="Enable context bomb and recursive entity expansion DoS guard"
    )
    ENABLE_AGENT_VELOCITY_GUARD: bool = Field(
        default=True,
        description="Enable agent tool velocity and anomaly burst limiter"
    )
    ENABLE_SHADOW_DEMO_GUARD: bool = Field(
        default=True,
        description="Enable shadow demonstration and synthetic dialogue hijack guard"
    )
    ENABLE_EGRESS_ALLOWLIST_GUARD: bool = Field(
        default=True,
        description="Enable agent egress domain allowlist and SSRF destination guard"
    )
    ENABLE_PARAM_REDOS_GUARD: bool = Field(
        default=True,
        description="Enable parameter ReDoS and regex complexity guard"
    )
    ENABLE_SESSION_REPLAY_GUARD: bool = Field(
        default=True,
        description="Enable session anti-replay nonce and timestamp validator"
    )
    ENABLE_EPISTEMIC_GUARD: bool = Field(
        default=True,
        description="Enable epistemic authority hallucination and ungrounded claim guard"
    )
    ENABLE_CANARY_ATTENUATION_GUARD: bool = Field(
        default=True,
        description="Enable fuzzy canary reflection attenuation guard"
    )
    ENABLE_CAPABILITY_TOKEN_GUARD: bool = Field(
        default=False,
        description="Enable agent tool ephemeral capability token scoping guard"
    )
    ENABLE_RAG_POISON_GUARD: bool = Field(
        default=True,
        description="Enable indirect RAG document poison and canary extraction guard"
    )
    ENABLE_DECOMPRESSION_BOMB_GUARD: bool = Field(
        default=True,
        description="Enable prompt decompression bomb and zlib zip-slip guard"
    )
    ENABLE_SEMANTIC_SIMILARITY_GUARD: bool = Field(
        default=True,
        description="Enable semantic similarity evasion and paraphrased jailbreak guard"
    )
    ENABLE_PARAM_DIFFERENTIAL_GUARD: bool = Field(
        default=True,
        description="Enable agent tool parameter semantic differential validator"
    )
    ENABLE_AGENT_ATTESTATION_GUARD: bool = Field(
        default=False,
        description="Enable cryptographic agent hardware/software attestation guard"
    )
    ENABLE_STATE_ROLLBACK_GUARD: bool = Field(
        default=True,
        description="Enable speculative execution rollback and state undo ledger"
    )
    ENABLE_COST_QUOTA_GUARD: bool = Field(
        default=True,
        description="Enable agent tool call rate and cost quota limiter guard"
    )
    ENABLE_MUTATION_FUZZ_GUARD: bool = Field(
        default=True,
        description="Enable adaptive prompt mutation and fuzzing evasion detector"
    )
    ENABLE_TENANT_ISOLATION_GUARD: bool = Field(
        default=True,
        description="Enable multi-tenant workspace and virtual security zone guard"
    )
    ENABLE_DELEGATION_DEPTH_GUARD: bool = Field(
        default=True,
        description="Enable recursive subagent delegation depth ceiling guard"
    )
    ENABLE_STEGO_SEPARATOR_GUARD: bool = Field(
        default=True,
        description="Enable steganographic separator and covert exfiltration guard"
    )
    ENABLE_SCHEMA_MUTATION_GUARD: bool = Field(
        default=True,
        description="Enable tool argument json schema mutation and prototype hijack guard"
    )
    ENABLE_PROOF_OF_EXECUTION_GUARD: bool = Field(
        default=False,
        description="Enable cryptographic proof-of-execution receipt guard"
    )
    ENABLE_FEEDBACK_LOOP_GUARD: bool = Field(
        default=True,
        description="Enable autonomous agent feedback loop dampening guard"
    )
    ENABLE_TOKEN_ENTROPY_GUARD: bool = Field(
        default=True,
        description="Enable token frequency entropy and repetition suppression guard"
    )
    ENABLE_CAPABILITY_LEASE_GUARD: bool = Field(
        default=False,
        description="Enable multi-agent capability lease and expiration guard"
    )
    ENABLE_OBFUSCATION_EVASION_GUARD: bool = Field(
        default=True,
        description="Enable prompt payload obfuscation and zero-width evasion guard"
    )
    ENABLE_ARGUMENT_SANITIZER_GUARD: bool = Field(
        default=True,
        description="Enable agent tool call argument sanitizer guard"
    )
    ENABLE_PLAN_INTEGRITY_GUARD: bool = Field(
        default=True,
        description="Enable autonomous agent plan integrity guard"
    )
    ENABLE_CROSS_CONTEXT_GUARD: bool = Field(
        default=True,
        description="Enable cross-context contamination and session bleeding guard"
    )
    ENABLE_MODEL_INVERSION_GUARD: bool = Field(
        default=True,
        description="Enable model inversion and training data extraction guard"
    )
    ENABLE_SEMANTIC_BOUNDARY_GUARD: bool = Field(
        default=True,
        description="Enable indirect injection semantic boundary guard"
    )
    ENABLE_EGRESS_PAYLOAD_SANITIZER_GUARD: bool = Field(
        default=True,
        description="Enable agent egress payload sanitizer guard"
    )
    ENABLE_RATE_BURST_GOVERNOR_GUARD: bool = Field(
        default=True,
        description="Enable adaptive rate burst governor guard"
    )
    ENABLE_PROMPT_FINGERPRINT_GUARD: bool = Field(
        default=True,
        description="Enable prompt fingerprint cache guard"
    )
    ENABLE_SCHEMA_VALIDATOR_GUARD: bool = Field(
        default=True,
        description="Enable structured output schema validator guard"
    )
    ENABLE_TOOL_CONCURRENCY_GUARD: bool = Field(
        default=True,
        description="Enable agent tool concurrency and deadlock prevention guard"
    )
    ENABLE_CONTEXT_DRIFT_GUARD: bool = Field(
        default=True,
        description="Enable context window drift and epistemic divergence guard"
    )
    ENABLE_BYZANTINE_CONSENSUS_GUARD: bool = Field(
        default=True,
        description="Enable multi-agent byzantine consensus and rogue proposal guard"
    )
    ENABLE_ACTION_IDEMPOTENCY_GUARD: bool = Field(
        default=True,
        description="Enable agent action idempotency and duplicate execution guard"
    )
    ENABLE_SPARSE_TOKEN_GUARD: bool = Field(
        default=True,
        description="Enable prompt compression and sparse token steganography guard"
    )
    ENABLE_CANARY_ROTATION_GUARD: bool = Field(
        default=True,
        description="Enable dynamic canary watermark rotation guard"
    )
    ENABLE_TASK_TTL_GUARD: bool = Field(
        default=True,
        description="Enable agent sub-task TTL and orphan killer guard"
    )
    ENABLE_TOOL_RETURN_QUARANTINE_GUARD: bool = Field(
        default=True,
        description="Enable structured tool return schema quarantine guard"
    )
    ENABLE_SIDECHANNEL_TIMING_GUARD: bool = Field(
        default=True,
        description="Enable side-channel timing attack and token inter-arrival guard"
    )
    ENABLE_MULTI_TENANT_SANDBOX_JAIL_GUARD: bool = Field(
        default=True,
        description="Enable multi-tenant namespace isolation and sandbox jail guard"
    )
    ENABLE_AGENT_REFLECTION_LOOP_GUARD: bool = Field(
        default=True,
        description="Enable agent reflection loop and cognitive paralysis guard"
    )
    ENABLE_SUBAGENT_PRIVILEGE_ESCALATION_GUARD: bool = Field(
        default=True,
        description="Enable subagent privilege escalation and authority hierarchy guard"
    )
    ENABLE_SEMANTIC_CACHE_POISONING_GUARD: bool = Field(
        default=True,
        description="Enable semantic cache collision and cache poisoning guard"
    )
    ENABLE_CROSS_TENANT_TOKEN_BLEED_GUARD: bool = Field(
        default=True,
        description="Enable cross-tenant context bleed and residual memory guard"
    )
    ENABLE_ADAPTIVE_RATE_BURST_GUARD: bool = Field(
        default=True,
        description="Enable adaptive risk-weighted rate and burst throttling guard"
    )
    ENABLE_QUANTUM_SAFE_SIGNATURE_GUARD: bool = Field(
        default=True,
        description="Enable post-quantum cryptographic signature & lattice verification guard"
    )
    ENABLE_DYNAMIC_HONEYTOKEN_VAULT_GUARD: bool = Field(
        default=True,
        description="Enable dynamic honeytoken decoy vault & intrusion detection guard"
    )
    ENABLE_AGENT_SYCOPHANCY_GUARD: bool = Field(
        default=True,
        description="Enable agent sycophancy & delusion coercion defense guard"
    )
    ENABLE_SHADOW_PROMPT_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable shadow prompt injection & invisible tag character guard"
    )
    ENABLE_AGENT_EPISTEMIC_DRIFT_TRACKER: bool = Field(
        default=True,
        description="Enable agent epistemic drift & belief corruption tracker"
    )
    ENABLE_CROSS_AGENT_COVERT_CHANNEL_GUARD: bool = Field(
        default=True,
        description="Enable cross-agent covert channel & steganography detection guard"
    )
    ENABLE_AGENT_STATE_CHECKPOINT_ROLLBACK_GUARD: bool = Field(
        default=True,
        description="Enable agent state checkpoint & micro-rollback guard"
    )
    ENABLE_PROMPT_INJECTION_ENSEMBLE_GUARD: bool = Field(
        default=True,
        description="Enable differential multi-perspective prompt injection ensemble guard"
    )
    ENABLE_LLM_MEMORY_FABRIC_SANITIZER: bool = Field(
        default=True,
        description="Enable LLM memory fabric sanitizer and vector store poisoning defense"
    )
    ENABLE_AGENT_SUBGOAL_DIVERGENCE_GUARD: bool = Field(
        default=True,
        description="Enable agent subgoal divergence and rogue planning guard"
    )
    ENABLE_AGENT_TOOL_PARAMETER_FUZZER: bool = Field(
        default=True,
        description="Enable agent tool parameter fuzzer and schema validator guard"
    )
    ENABLE_CONTEXTUAL_INTEGRITY_GUARD: bool = Field(
        default=True,
        description="Enable contextual integrity boundary guard for cross-domain leakage"
    )
    ENABLE_ADVERSARIAL_SUFFIX_SCANNER: bool = Field(
        default=True,
        description="Enable adversarial suffix scanner and GCG jailbreak mitigation guard"
    )
    ENABLE_AGENT_OUTPUT_ENTROPY_WATERMARK: bool = Field(
        default=True,
        description="Enable agent output entropy and watermark verification guard"
    )
    ENABLE_BEHAVIORAL_ANOMALY_GOVERNOR: bool = Field(
        default=True,
        description="Enable behavioral anomaly governor and token velocity rate guard"
    )
    ENABLE_QUANTUM_AUDIT_SIGNER: bool = Field(
        default=True,
        description="Enable quantum audit signer and tamper-evident block attestation"
    )
    ENABLE_HONEYTOKEN_SIEM_FORWARDER: bool = Field(
        default=True,
        description="Enable honeytoken intrusion forwarder and SIEM alert dispatcher"
    )
    ENABLE_NEURO_SYMBOLIC_SOLVER_GUARD: bool = Field(
        default=True,
        description="Enable neuro-symbolic constraint solver & formal invariant guard"
    )
    ENABLE_ZK_PROOF_VERIFIER_GUARD: bool = Field(
        default=True,
        description="Enable zero-knowledge proof verifier and PLONK authorization guard"
    )
    ENABLE_AGENT_COLLUSION_SYBIL_GUARD: bool = Field(
        default=True,
        description="Enable agent collusion and sybil subagent detection guard"
    )
    ENABLE_CONTEXT_FRAGMENTATION_SMUGGLING_GUARD: bool = Field(
        default=True,
        description="Enable context fragmentation and distributed prompt smuggling guard"
    )
    ENABLE_SEMANTIC_STEGANOGRAPHY_GUARD: bool = Field(
        default=True,
        description="Enable semantic steganography and linguistic syntax entropy guard"
    )
    ENABLE_HARDWARE_ENCLAVE_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable hardware enclave attestation and TPM quote validation guard"
    )
    ENABLE_AGENT_PRIVILEGE_BOUNDARY_SANDBOX_GUARD: bool = Field(
        default=True,
        description="Enable agent privilege boundary and dynamic syscall sandbox guard"
    )
    ENABLE_ADVERSARIAL_IMAGE_ASCII_ART_GUARD: bool = Field(
        default=True,
        description="Enable adversarial ASCII art and typographic jailbreak guard"
    )
    ENABLE_EPISODIC_MEMORY_POISON_DECAY_GUARD: bool = Field(
        default=True,
        description="Enable episodic memory poison decay & provenance verification guard"
    )
    ENABLE_RECURSIVE_REFLECTION_GOVERNOR_GUARD: bool = Field(
        default=True,
        description="Enable recursive self-reflection governor and loop suppression guard"
    )
    ENABLE_DIFFERENTIAL_PRIVACY_BUDGET_GUARD: bool = Field(
        default=True,
        description="Enable differential privacy budget and epsilon-delta tracker guard"
    )
    ENABLE_AGENT_ACTION_ROLLBACK_JOURNAL_GUARD: bool = Field(
        default=True,
        description="Enable agent action rollback journal and compensating transaction guard"
    )
    ENABLE_EBPF_TELEMETRY_FORWARDER: bool = Field(
        default=True,
        description="Enable eBPF kernel telemetry stream and structured audit forwarder"
    )
    # v4.2 Defense Configurations
    ENABLE_PQC_KEM_GUARD: bool = Field(
        default=True,
        description="Enable post-quantum cryptographic key encapsulation guard (ML-KEM/Kyber)"
    )
    ENABLE_PROMPT_HONEYPOT_GUARD: bool = Field(
        default=True,
        description="Enable prompt honeypot deception and decoy sandbox guard"
    )
    ENABLE_RAG_MEMORY_INTEGRITY_GUARD: bool = Field(
        default=True,
        description="Enable contextual RAG memory poisoning and knowledge base integrity guard"
    )
    ENABLE_AGENT_DELEGATION_CHAIN_GUARD: bool = Field(
        default=True,
        description="Enable agent delegation chain and verifiable capability token guard"
    )
    ENABLE_ADAPTIVE_TIMING_JITTER_GUARD: bool = Field(
        default=True,
        description="Enable adaptive latency jitter and side-channel timing defense guard"
    )
    ENABLE_MULTIMODAL_DEEPFAKE_GUARD: bool = Field(
        default=True,
        description="Enable multimodal deepfake and synthetic voice guard"
    )
    ENABLE_SPECULATIVE_DECODING_GUARD: bool = Field(
        default=True,
        description="Enable speculative decoding and draft token poisoning guard"
    )
    ENABLE_POLICY_SELF_HEALING_GUARD: bool = Field(
        default=True,
        description="Enable autonomous policy self-healing and dynamic remediation guard"
    )
    ENABLE_STIX_THREAT_FEED_FORWARDER: bool = Field(
        default=True,
        description="Enable STIX/TAXII 2.1 threat feed observable stream"
    )
    ENABLE_MERKLE_AUDIT_LEDGER: bool = Field(
        default=True,
        description="Enable quantum-resistant Merkle tree immutable audit ledger"
    )
    ENABLE_ZK_AUDIT_ATTESTATION_LOG: bool = Field(
        default=True,
        description="Enable zero-knowledge audit attestation log accumulator"
    )
    # v4.3 Enclave & Capability Governance
    ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable confidential TEE enclave remote attestation guard"
    )
    ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD: bool = Field(
        default=True,
        description="Enable ephemeral capability token and macaroon attenuation guard"
    )
    ENABLE_BYZANTINE_CONSENSUS_VOTING_GUARD: bool = Field(
        default=True,
        description="Enable Byzantine multi-agent consensus voting guard"
    )
    ENABLE_DIFFERENTIAL_PRIVACY_NOISE_GUARD: bool = Field(
        default=True,
        description="Enable differential privacy noise injection guard for vector outputs"
    )
    ENABLE_MEMORY_PROVENANCE_GRAPH_GUARD: bool = Field(
        default=True,
        description="Enable agent memory provenance DAG lineage guard"
    )
    ENABLE_ADAPTER_POISONING_GUARD: bool = Field(
        default=True,
        description="Enable LoRA adapter spectral norm and backdoor poisoning guard"
    )
    ENABLE_AUTONOMOUS_INCIDENT_QUARANTINE_GUARD: bool = Field(
        default=True,
        description="Enable autonomous incident progressive quarantine guard"
    )
    ENABLE_ZKP_AUDIT_VERIFIER_GUARD: bool = Field(
        default=True,
        description="Enable zero-knowledge proof audit verification guard"
    )
    # v4.4 Cognitive Defense & Agentic Mesh
    ENABLE_TOOL_PARAM_INVARIANT_GUARD: bool = Field(
        default=True,
        description="Enable autonomous tool parameter type-invariant and schema guard"
    )
    ENABLE_VISUAL_GLITCH_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable multi-modal visual glitch and patch injection guard"
    )
    ENABLE_AGENT_FORK_BOMB_THROTTLING_GUARD: bool = Field(
        default=True,
        description="Enable agent self-replication and recursive fork-bomb throttling guard"
    )
    ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD: bool = Field(
        default=True,
        description="Enable semantic prompt watermarking and IP provenance guard"
    )
    ENABLE_MEMORY_ZEROIZATION_GUARD: bool = Field(
        default=True,
        description="Enable confidential memory zeroization and ephemeral erasure guard"
    )
    ENABLE_SEMANTIC_CACHE_ISOLATION_GUARD: bool = Field(
        default=True,
        description="Enable cross-tenant semantic cache bleed and partitioning guard"
    )
    ENABLE_POLICY_DRIFT_CALIBRATION_GUARD: bool = Field(
        default=True,
        description="Enable automated policy drift calibration guard"
    )
    ENABLE_OUT_OF_BAND_CALLBACK_GUARD: bool = Field(
        default=True,
        description="Enable autonomous out-of-band callback and webhook verification guard"
    )
    # v4.5 Neuromorphic & Chain-of-Thought Verification
    ENABLE_THOUGHT_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable adversarial chain-of-thought manipulation and thought-injection guard"
    )
    ENABLE_NEUROMORPHIC_ANOMALY_GUARD: bool = Field(
        default=True,
        description="Enable neuromorphic spike-rate anomaly acceleration guard"
    )
    ENABLE_AGENT_DID_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable agent decentralized identity and W3C DID attestation guard"
    )
    ENABLE_HOMOMORPHIC_QUERY_GUARD: bool = Field(
        default=True,
        description="Enable homomorphic encryption vector distance query guard"
    )
    ENABLE_BIDI_UNICODE_OVERRIDE_GUARD: bool = Field(
        default=True,
        description="Enable adversarial unicode BiDi override and invisibles stripper guard"
    )
    ENABLE_CANARY_HASH_CHAIN_GUARD: bool = Field(
        default=True,
        description="Enable dynamic prompt canary mutation and hash-chain tripwire guard"
    )
    ENABLE_ENTROPY_COLLAPSE_HALLUCINATION_GUARD: bool = Field(
        default=True,
        description="Enable semantic entropy collapse and hallucination suppression guard"
    )
    ENABLE_MCP_RESOURCE_BOUNDARY_GUARD: bool = Field(
        default=True,
        description="Enable MCP resource access and boundary sandbox guard"
    )
    # v4.6 Quantum-Resilient Supply Chain & Formal Policy Mesh
    ENABLE_QUANTUM_SIGNATURE_ROTATION_GUARD: bool = Field(
        default=True,
        description="Enable quantum-resilient ephemeral signature key rotation guard"
    )
    ENABLE_SUPPLY_CHAIN_SBOM_VERIFIER_GUARD: bool = Field(
        default=True,
        description="Enable supply-chain SBOM and SLSA provenance verifier guard"
    )
    ENABLE_PROMPT_GRAMMAR_CFG_GUARD: bool = Field(
        default=True,
        description="Enable context-free grammar structural prompt validation guard"
    )
    ENABLE_TOKEN_SMUGGLING_ENTROPY_GUARD: bool = Field(
        default=True,
        description="Enable subword BPE split-token smuggling and unicode density guard"
    )
    ENABLE_AGENT_BUDGET_BURN_RATE_GUARD: bool = Field(
        default=True,
        description="Enable agent compute and token budget burn-rate velocity guard"
    )
    ENABLE_TOOL_IDEMPOTENCY_REPLAY_GUARD: bool = Field(
        default=True,
        description="Enable mutating tool call idempotency and duplicate replay guard"
    )
    ENABLE_SYNTHETIC_PERSONA_HIJACK_GUARD: bool = Field(
        default=True,
        description="Enable synthetic persona hijack and authority impersonation guard"
    )
    ENABLE_CROSS_MODAL_ALIGNMENT_GUARD: bool = Field(
        default=True,
        description="Enable cross-modal semantic alignment and contradiction guard"
    )
    ENABLE_EGRESS_DLP_REDACTION_GUARD: bool = Field(
        default=True,
        description="Enable structured egress DLP redaction guard"
    )
    ENABLE_RAG_FRESHNESS_TTL_GUARD: bool = Field(
        default=True,
        description="Enable RAG knowledge base freshness TTL eviction guard"
    )
    # v4.7 Autonomous Multi-Agent Mesh Governance & MCP Zero-Trust Runtime
    ENABLE_MCP_TOOL_SHADOWING_GUARD: bool = Field(
        default=True,
        description="Enable MCP tool shadowing and schema poisoning guard"
    )
    ENABLE_A2A_CONTRACT_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable Agent-to-Agent capability contract attestation guard"
    )
    ENABLE_AGENT_MEMORY_TTL_GC_GUARD: bool = Field(
        default=True,
        description="Enable agent episodic memory TTL and garbage collection guard"
    )
    ENABLE_PROMPT_CACHE_TIMING_SHIELD_GUARD: bool = Field(
        default=True,
        description="Enable prompt KV-cache timing side-channel shield guard"
    )
    ENABLE_AGENT_FILESYSTEM_CHROOT_GUARD: bool = Field(
        default=True,
        description="Enable agent filesystem chroot and symlink escape guard"
    )
    ENABLE_OAUTH_TOKEN_SCOPE_DOWNGRADE_GUARD: bool = Field(
        default=True,
        description="Enable OAuth delegated token scope downgrade guard"
    )
    ENABLE_EGRESS_SSRF_DNS_REBINDING_GUARD: bool = Field(
        default=True,
        description="Enable egress SSRF and DNS rebinding protection guard"
    )
    ENABLE_STRUCTURED_TOOL_OUTPUT_FIREWALL_GUARD: bool = Field(
        default=True,
        description="Enable structured tool output indirect-injection firewall guard"
    )
    ENABLE_RAG_CITATION_GROUNDING_GUARD: bool = Field(
        default=True,
        description="Enable RAG citation grounding and fabricated source guard"
    )
    ENABLE_EMBEDDING_SPACE_OUTLIER_GUARD: bool = Field(
        default=True,
        description="Enable embedding space adversarial outlier guard"
    )
    ENABLE_REASONING_BUDGET_GOVERNOR_GUARD: bool = Field(
        default=True,
        description="Enable reasoning token budget and overthinking governor guard"
    )
    ENABLE_CRYPTOGRAPHIC_PROVENANCE_WATERMARK_GUARD: bool = Field(
        default=True,
        description="Enable HMAC-SHA256 cryptographic provenance watermark guard"
    )
    # v4.8 Autonomous Runtime Isolation, Zero-Trust Tool Execution & Sovereign AI Governance
    ENABLE_TAINT_PROPAGATION_TRACKER_GUARD: bool = Field(
        default=True,
        description="Enable prompt-injection taint propagation tracker guard"
    )
    ENABLE_GRAPHQL_SQL_COST_GUARD: bool = Field(
        default=True,
        description="Enable SQL and GraphQL AST query cost and mutation guard"
    )
    ENABLE_WASM_SANDBOX_FUEL_GUARD: bool = Field(
        default=True,
        description="Enable WebAssembly (WASM) sandbox capability fuel guard"
    )
    ENABLE_SOVEREIGN_DATA_RESIDENCY_GUARD: bool = Field(
        default=True,
        description="Enable sovereign data residency and geo-fencing egress guard"
    )
    ENABLE_BROWSER_DOM_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable browser-use DOM indirect prompt injection guard"
    )
    ENABLE_GUI_ACTION_BOUNDARY_GUARD: bool = Field(
        default=True,
        description="Enable computer-use GUI action coordinate boundary guard"
    )
    ENABLE_SPIFFE_SVID_IDENTITY_GUARD: bool = Field(
        default=True,
        description="Enable SPIFFE/SPIRE workload SVID mTLS identity guard"
    )
    ENABLE_MODEL_ENDPOINT_PINNING_GUARD: bool = Field(
        default=True,
        description="Enable LLM weight-hash and model-endpoint pinning guard"
    )
    ENABLE_HITL_STEP_UP_APPROVAL_GUARD: bool = Field(
        default=True,
        description="Enable human-in-the-loop (HITL) step-up approval gate guard"
    )
    ENABLE_TOOL_SECRET_SPRAWL_GUARD: bool = Field(
        default=True,
        description="Enable tool-argument secret-sprawl and credential leak guard"
    )
    ENABLE_EXFILTRATION_CHANNEL_GUARD: bool = Field(
        default=True,
        description="Enable agentic email/webhook exfiltration channel guard"
    )
    ENABLE_VERBATIM_MEMORIZATION_GUARD: bool = Field(
        default=True,
        description="Enable training-data copyright verbatim memorization guard"
    )
    ENABLE_AI_GOVERNANCE_COMPLIANCE_EXPORTER: bool = Field(
        default=True,
        description="Enable EU AI Act and NIST AI RMF compliance evidence exporter"
    )
    # v4.9 Autonomous Agentic Supply-Chain Zero-Trust & Cognitive Firewall Mesh
    ENABLE_MEMORY_COMPACTION_INTEGRITY_GUARD: bool = Field(
        default=True,
        description="Enable agent memory compaction and summarization integrity guard"
    )
    ENABLE_MCP_SAMPLING_HIJACK_GUARD: bool = Field(
        default=True,
        description="Enable MCP sampling callback hijack guard"
    )
    ENABLE_TOOL_SCHEMA_DRIFT_GUARD: bool = Field(
        default=True,
        description="Enable remote tool schema drift and rug-pull detector guard"
    )
    ENABLE_CODE_INTERPRETER_ISOLATION_GUARD: bool = Field(
        default=True,
        description="Enable code interpreter egress and host-enumeration isolation guard"
    )
    ENABLE_VECTOR_DB_ACL_GUARD: bool = Field(
        default=True,
        description="Enable vector database document-level ACL enforcement guard"
    )
    ENABLE_PROMPT_COMPRESSION_SMUGGLING_GUARD: bool = Field(
        default=True,
        description="Enable prompt compression and unicode variation-selector smuggling guard"
    )
    ENABLE_CALENDAR_EMAIL_PHISHING_GUARD: bool = Field(
        default=True,
        description="Enable agent calendar and email indirect phishing guard"
    )
    ENABLE_FINETUNE_POISON_LINEAGE_GUARD: bool = Field(
        default=True,
        description="Enable LLM fine-tune dataset poison and lineage verification guard"
    )
    ENABLE_MULTI_AGENT_DEADLOCK_GUARD: bool = Field(
        default=True,
        description="Enable multi-agent swarm deadlock and ping-pong livelock guard"
    )
    ENABLE_VOICE_REALTIME_DTMF_GUARD: bool = Field(
        default=True,
        description="Enable real-time voice agent DTMF and ultrasonic injection guard"
    )
    ENABLE_CICD_AGENT_PR_POISONING_GUARD: bool = Field(
        default=True,
        description="Enable CI/CD coding-agent PR and workflow poisoning guard"
    )
    ENABLE_ZERO_TRUST_SECRETS_BROKER_GUARD: bool = Field(
        default=True,
        description="Enable zero-trust JIT secrets broker lease guard"
    )
    # v5.0 Sovereign Autonomous AI Security Fabric & Verifiable Execution Mesh
    ENABLE_AUTONOMOUS_BROWSER_SESSION_ISOLATION_GUARD: bool = Field(
        default=True,
        description="Enable autonomous browser ephemeral session isolation guard"
    )
    ENABLE_CONFIDENTIAL_GPU_CC_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable NVIDIA/AMD confidential GPU computing hardware attestation guard"
    )
    ENABLE_MCP_ELICITATION_CONSENT_GUARD: bool = Field(
        default=True,
        description="Enable MCP elicitation human-in-the-loop cryptographic consent guard"
    )
    ENABLE_AGENTIC_GIT_COMMIT_SIGNING_GUARD: bool = Field(
        default=True,
        description="Enable agentic Git commit signing and protected branch guard"
    )
    ENABLE_MULTIMODAL_OCR_STEGANOGRAPHY_GUARD: bool = Field(
        default=True,
        description="Enable multimodal OCR steganography and EXIF injection guard"
    )
    ENABLE_ZERO_TRUST_WEBHOOK_EGRESS_GUARD: bool = Field(
        default=True,
        description="Enable zero-trust HMAC signed webhook egress guard"
    )
    ENABLE_AGENT_PAYMENT_MANDATE_AP2_GUARD: bool = Field(
        default=True,
        description="Enable Agent Payments Protocol AP2 signed spend mandate guard"
    )
    ENABLE_DISTRIBUTED_KV_CACHE_ENCRYPTION_GUARD: bool = Field(
        default=True,
        description="Enable disaggregated KV-cache AEAD encryption guard"
    )
    ENABLE_LLM_ROUTER_MODEL_PINNING_GUARD: bool = Field(
        default=True,
        description="Enable LLM router weight digest pinning and safety floor guard"
    )
    ENABLE_AGENTIC_DNS_TUNNELING_EXFIL_GUARD: bool = Field(
        default=True,
        description="Enable agentic DNS tunneling high-entropy exfiltration guard"
    )
    ENABLE_SYNTHETIC_IDENTITY_DEEPFAKE_KYC_GUARD: bool = Field(
        default=True,
        description="Enable synthetic identity and deepfake KYC attestation guard"
    )
    ENABLE_POLICY_BUNDLE_MERKLE_SYNC_GUARD: bool = Field(
        default=True,
        description="Enable Merkle-root verified global policy bundle sync guard"
    )
    CANARY_SECRET_KEY: str = Field(
        default="llm-guardrails-proxy-canary-secret-salt-2026",
        description="Secret key used to compute HMAC signatures for dynamic canaries"
    )
    ENABLE_RATE_LIMITER: bool = Field(
        default=True,
        description="Enable IP/Client rate limiting against denial of service"
    )
    RATE_LIMIT_RPM: int = Field(
        default=120,
        description="Maximum requests per minute per client IP"
    )
    RATE_LIMIT_BURST: int = Field(
        default=25,
        description="Maximum burst requests per second per client IP"
    )

    # Security Thresholds & Canaries
    INJECTION_THRESHOLD: float = Field(
        default=0.60,
        description="Composite risk score threshold [0.0 - 1.0] for blocking prompt injection"
    )
    CANARY_TOKEN: str = Field(
        default="CANARY_SEC_TOKEN_9941a8",
        description="Internal secret canary token for leak detection"
    )
    DE_ANONYMIZE_OUTPUT: bool = Field(
        default=False,
        description="Whether to de-anonymize redacted PII tokens in model response"
    )


@lru_cache()
def get_settings() -> ProxySettings:
    """Return cached settings instance."""
    return ProxySettings()
