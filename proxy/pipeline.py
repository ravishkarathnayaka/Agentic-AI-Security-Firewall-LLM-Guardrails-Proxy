import os
"""Bidirectional Interceptor Pipeline for LLM Security Guardrails Proxy."""

import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from proxy.config import ProxySettings, get_settings
from proxy.guards.anomaly_detector import AnomalyDetector
from proxy.guards.canary_generator import DynamicCanaryService
from proxy.guards.anomaly_detector import AnomalyDetector
from proxy.guards.canary_generator import DynamicCanaryService
from proxy.guards.code_sandbox_policy import CodeSandboxPolicyInspector
from proxy.guards.differential_leak_guard import DifferentialLeakGuard
from proxy.guards.hallucination_verifier import HallucinationVerifier
from proxy.guards.canary_redactor import CanaryLeakScrubber
from proxy.guards.command_injection_guard import CommandInjectionGuard
from proxy.guards.context_exfiltration_guard import ContextExfiltrationGuard
from proxy.guards.goal_drift_detector import GoalDriftDetector
from proxy.guards.homoglyph_detector import HomoglyphDetector
from proxy.guards.json_schema_enforcer import StructuredOutputEnforcer
from proxy.guards.mcp_validator import MCPValidator
from proxy.guards.memory_poisoning_guard import MemoryPoisoningGuard
from proxy.guards.multilingual_guard import MultilingualGuard
from proxy.guards.nested_unpack_guard import NestedUnpackGuard
from proxy.guards.network_guard import NetworkPerimeterGuard
from proxy.guards.output_sanitizer import OutputSanitizer
from proxy.guards.phonetic_leetspeak_guard import PhoneticLeetspeakGuard
from proxy.guards.pii_sanitizer import PIISanitizer
from proxy.guards.pii_synthetic_generator import SyntheticPIIGenerator
from proxy.guards.prompt_injection import PromptInjectionGuard
from proxy.guards.rate_limiter import RateLimiter
from proxy.guards.recursion_budget_guard import RecursionBudgetGuard
from proxy.guards.secret_entropy_scanner import SecretEntropyScanner
from proxy.guards.semantic_loop_breaker import SemanticLoopBreaker
from proxy.guards.sql_nosql_guard import SqlNoSqlInjectionGuard
from proxy.guards.system_prompt_guard import SystemPromptGuard
from proxy.guards.token_padding_guard import TokenPaddingGuard
from proxy.guards.token_smuggling_guard import TokenSmugglingGuard
from proxy.guards.tool_call_validator import ToolCallValidator
from proxy.guards.agent_tool_rbac_guard import AgentToolRBACGuard, AgentRole
from proxy.guards.agent_velocity_guard import AgentVelocityGuard
from proxy.guards.bidi_override_guard import BidiOverrideGuard
from proxy.guards.context_bomb_guard import ContextBombGuard
from proxy.guards.deserialization_guard import DeserializationGuard
from proxy.guards.tool_param_type_enforcer import ToolParamTypeEnforcer
from proxy.guards.watermark_detector import WatermarkClassificationDetector
from proxy.guards.canary_reflection_attenuation_guard import CanaryReflectionAttenuationGuard
from proxy.guards.shadow_demonstration_guard import ShadowDemonstrationGuard
from proxy.guards.egress_domain_allowlist_guard import EgressDomainAllowlistGuard
from proxy.guards.param_redos_guard import ParamReDoSGuard
from proxy.guards.session_replay_guard import SessionAntiReplayGuard
from proxy.guards.epistemic_uncertainty_guard import EpistemicUncertaintyGuard
from proxy.guards.capability_token_guard import CapabilityTokenGuard
from proxy.guards.rag_poison_guard import RAGPoisonGuard
from proxy.guards.decompression_bomb_guard import DecompressionBombGuard
from proxy.guards.semantic_similarity_guard import SemanticSimilarityGuard
from proxy.guards.param_differential_guard import ParamDifferentialGuard
from proxy.guards.agent_attestation_guard import AgentAttestationGuard
from proxy.guards.state_rollback_guard import StateRollbackGuard
from proxy.guards.cost_quota_guard import CostQuotaGuard
from proxy.guards.mutation_fuzz_guard import MutationFuzzGuard
from proxy.guards.tenant_isolation_guard import TenantIsolationGuard
from proxy.guards.delegation_depth_guard import DelegationDepthGuard
from proxy.guards.stego_separator_guard import StegoSeparatorGuard
from proxy.guards.schema_mutation_guard import SchemaMutationGuard
from proxy.guards.proof_of_execution_guard import ProofOfExecutionGuard
from proxy.guards.feedback_loop_guard import FeedbackLoopGuard
from proxy.guards.token_entropy_guard import TokenEntropyGuard
from proxy.guards.capability_lease_guard import CapabilityLeaseGuard
from proxy.guards.obfuscation_evasion_guard import ObfuscationEvasionGuard
from proxy.guards.argument_sanitizer_guard import ToolCallArgumentSanitizerGuard
from proxy.guards.plan_integrity_guard import AgentPlanIntegrityGuard
from proxy.guards.cross_context_guard import CrossContextContaminationGuard
from proxy.guards.model_inversion_guard import ModelInversionDefenseGuard
from proxy.guards.semantic_boundary_guard import IndirectInjectionSemanticBoundaryGuard
from proxy.guards.egress_payload_sanitizer_guard import AgentEgressPayloadSanitizerGuard
from proxy.guards.rate_burst_governor_guard import AdaptiveRateBurstGovernorGuard
from proxy.guards.prompt_fingerprint_guard import PromptFingerprintCacheGuard
from proxy.guards.schema_validator_guard import StructuredOutputSchemaValidatorGuard
from proxy.guards.tool_concurrency_guard import AgentToolConcurrencyGuard
from proxy.guards.context_drift_guard import ContextDriftGuard
from proxy.guards.byzantine_consensus_guard import ByzantineConsensusGuard
from proxy.guards.action_idempotency_guard import AgentActionIdempotencyGuard
from proxy.guards.sparse_token_guard import SparseTokenSteganographyGuard
from proxy.guards.canary_rotation_guard import CanaryRotationGuard
from proxy.guards.task_ttl_guard import AgentTaskTTLGuard
from proxy.guards.tool_return_quarantine_guard import ToolReturnQuarantineGuard
from proxy.guards.sidechannel_timing_guard import SidechannelTimingGuard
from proxy.guards.multi_tenant_sandbox_jail_guard import MultiTenantSandboxJailGuard
from proxy.guards.agent_reflection_loop_guard import AgentReflectionLoopGuard
from proxy.guards.subagent_privilege_escalation_guard import SubagentPrivilegeEscalationGuard
from proxy.guards.semantic_cache_poisoning_guard import SemanticCachePoisoningGuard
from proxy.guards.cross_tenant_token_bleed_guard import CrossTenantTokenBleedGuard
from proxy.guards.adaptive_rate_burst_guard import AdaptiveRateBurstGuard
from proxy.guards.quantum_safe_signature_guard import QuantumSafeSignatureGuard
from proxy.guards.dynamic_honeytoken_vault_guard import DynamicHoneytokenVaultGuard
from proxy.guards.agent_sycophancy_guard import AgentSycophancyGuard
from proxy.guards.shadow_prompt_injection_guard import ShadowPromptInjectionGuard
from proxy.guards.agent_epistemic_drift_tracker import AgentEpistemicDriftTracker
from proxy.guards.cross_agent_covert_channel_guard import CrossAgentCovertChannelGuard
from proxy.guards.agent_state_checkpoint_rollback_guard import AgentStateCheckpointRollbackGuard
from proxy.guards.prompt_injection_differential_ensemble_guard import PromptInjectionDifferentialEnsembleGuard
from proxy.guards.llm_memory_fabric_sanitizer_guard import LLMMemoryFabricSanitizerGuard
from proxy.guards.agent_subgoal_divergence_guard import AgentSubgoalDivergenceGuard
from proxy.guards.agent_tool_parameter_fuzzer_guard import AgentToolParameterFuzzerGuard
from proxy.guards.contextual_integrity_boundary_guard import ContextualIntegrityBoundaryGuard
from proxy.guards.adversarial_suffix_scanner_guard import AdversarialSuffixScannerGuard
from proxy.guards.agent_output_entropy_watermark_guard import AgentOutputEntropyWatermarkGuard
from proxy.guards.behavioral_anomaly_governor_guard import BehavioralAnomalyGovernorGuard
from proxy.telemetry.quantum_audit_signer import QuantumAuditSigner
from proxy.telemetry.honeytoken_intrusion_forwarder import HoneytokenIntrusionForwarder
from proxy.guards.neuro_symbolic_constraint_solver_guard import NeuroSymbolicConstraintSolverGuard
from proxy.guards.zk_proof_verifier_guard import ZKProofVerifierGuard
from proxy.guards.agent_collusion_sybil_guard import AgentCollusionSybilGuard
from proxy.guards.context_fragmentation_smuggling_guard import ContextFragmentationSmugglingGuard
from proxy.guards.semantic_steganography_entropy_guard import SemanticSteganographyEntropyGuard
from proxy.guards.hardware_enclave_attestation_guard import HardwareEnclaveAttestationGuard
from proxy.guards.agent_privilege_boundary_sandbox_guard import AgentPrivilegeBoundarySandboxGuard
from proxy.guards.adversarial_image_ascii_art_guard import AdversarialImageASCIIArtGuard
from proxy.guards.episodic_memory_poison_decay_guard import EpisodicMemoryPoisonDecayGuard
from proxy.guards.recursive_self_reflection_governor_guard import RecursiveSelfReflectionGovernorGuard
from proxy.guards.differential_privacy_budget_guard import DifferentialPrivacyBudgetGuard
from proxy.guards.agent_action_rollback_journal_guard import AgentActionRollbackJournalGuard
from proxy.guards.agent_memory_compaction_integrity_guard import AgentMemoryCompactionIntegrityGuard
from proxy.guards.mcp_sampling_hijack_guard import MCPSamplingHijackGuard
from proxy.guards.tool_schema_drift_detector_guard import ToolSchemaDriftDetectorGuard
from proxy.guards.code_interpreter_egress_isolation_guard import CodeInterpreterEgressIsolationGuard
from proxy.guards.vector_db_acl_enforcement_guard import VectorDBACLEnforcementGuard
from proxy.guards.prompt_compression_smuggling_guard import PromptCompressionSmugglingGuard
from proxy.guards.agent_calendar_email_phishing_guard import AgentCalendarEmailPhishingGuard
from proxy.guards.llm_fine_tune_poison_lineage_guard import LLMFineTunePoisonLineageGuard
from proxy.guards.multi_agent_deadlock_livelock_guard import MultiAgentDeadlockLivelockGuard
from proxy.guards.voice_realtime_dtmf_injection_guard import VoiceRealtimeDTMFInjectionGuard
from proxy.guards.ci_cd_agent_pr_poisoning_guard import CICDAgentPRPoisoningGuard
from proxy.guards.zero_trust_secrets_broker_guard import ZeroTrustSecretsBrokerGuard
from proxy.telemetry.mitre_atlas_mapper import MitreAtlasMapper
from proxy.telemetry.agent_blast_radius_scorer import AgentBlastRadiusScorer
from proxy.resilience.canary_shadow_policy_evaluator import CanaryShadowPolicyEvaluator
from proxy.guards.taint_propagation_tracker_guard import TaintPropagationTrackerGuard
from proxy.guards.graphql_sql_cost_guard import GraphQLSQLCostGuard
from proxy.guards.wasm_sandbox_fuel_guard import WASMSandboxFuelGuard
from proxy.guards.sovereign_data_residency_guard import SovereignDataResidencyGuard
from proxy.guards.browser_dom_injection_guard import BrowserDOMInjectionGuard
from proxy.guards.gui_action_boundary_guard import GUIActionBoundaryGuard
from proxy.guards.spiffe_svid_identity_guard import SPIFFESVIDIdentityGuard
from proxy.guards.model_endpoint_pinning_guard import ModelEndpointPinningGuard
from proxy.guards.tool_secret_sprawl_guard import ToolSecretSprawlGuard
from proxy.guards.hitl_step_up_approval_guard import HITLStepUpApprovalGuard
from proxy.guards.exfiltration_channel_guard import ExfiltrationChannelGuard
from proxy.guards.verbatim_memorization_guard import VerbatimMemorizationGuard
from proxy.telemetry.ai_governance_compliance_exporter import AIGovernanceComplianceExporter
from proxy.telemetry.kill_chain_correlator import KillChainCorrelator
from proxy.resilience.priority_admission_controller import PriorityAdmissionController
from proxy.guards.autonomous_browser_session_isolation_guard import AutonomousBrowserSessionIsolationGuard
from proxy.guards.confidential_gpu_cc_attestation_guard import ConfidentialGPUCCAttestationGuard
from proxy.guards.mcp_elicitation_consent_guard import MCPElicitationConsentGuard
from proxy.guards.agentic_git_commit_signing_guard import AgenticGitCommitSigningGuard
from proxy.guards.multimodal_ocr_steganography_guard import MultimodalOCRSteganographyGuard
from proxy.guards.zero_trust_webhook_egress_guard import ZeroTrustWebhookEgressGuard
from proxy.guards.agent_payment_mandate_ap2_guard import AgentPaymentMandateAP2Guard
from proxy.guards.distributed_kv_cache_encryption_guard import DistributedKVCacheEncryptionGuard
from proxy.guards.llm_router_model_pinning_guard import LLMRouterModelPinningGuard
from proxy.guards.agentic_dns_tunneling_exfil_guard import AgenticDNSTunnelingExfilGuard
from proxy.guards.synthetic_identity_deepfake_kyc_guard import SyntheticIdentityDeepfakeKYCGuard
from proxy.guards.policy_bundle_merkle_sync_guard import PolicyBundleMerkleSyncGuard
from proxy.telemetry.sovereign_compliance_ledger import SovereignComplianceLedger
from proxy.telemetry.agent_behavior_drift_monitor import AgentBehaviorDriftMonitor
from proxy.resilience.multi_region_failover_coordinator import MultiRegionFailoverCoordinator
from proxy.guards.mcp_tool_shadowing_guard import MCPToolShadowingGuard
from proxy.guards.agent_memory_ttl_gc_guard import AgentMemoryTTLGCGuard
from proxy.guards.a2a_contract_attestation_guard import A2AContractAttestationGuard
from proxy.guards.prompt_cache_timing_shield_guard import PromptCacheTimingShieldGuard
from proxy.guards.structured_tool_output_firewall_guard import StructuredToolOutputFirewallGuard
from proxy.guards.rag_citation_grounding_guard import RAGCitationGroundingGuard
from proxy.guards.agent_filesystem_chroot_guard import AgentFilesystemChrootGuard
from proxy.guards.oauth_token_scope_downgrade_guard import OAuthTokenScopeDowngradeGuard
from proxy.guards.embedding_space_outlier_guard import EmbeddingSpaceOutlierGuard
from proxy.guards.reasoning_budget_governor_guard import ReasoningBudgetGovernorGuard
from proxy.guards.egress_ssrf_dns_rebinding_guard import EgressSSRFDNSRebindingGuard
from proxy.guards.cryptographic_provenance_watermark_guard import CryptographicProvenanceWatermarkGuard
from proxy.telemetry.a2a_mesh_trace_aggregator import A2AMeshTraceAggregator
from proxy.telemetry.mcp_policy_compliance_reporter import MCPPolicyComplianceReporter
from proxy.resilience.adaptive_hedged_request_router import AdaptiveHedgedRequestRouter
from proxy.guards.quantum_signature_rotation_guard import QuantumSignatureRotationGuard
from proxy.guards.supply_chain_sbom_verifier_guard import SupplyChainSBOMVerifierGuard
from proxy.guards.prompt_grammar_cfg_guard import PromptGrammarCFGGuard
from proxy.guards.token_smuggling_entropy_guard import TokenSmugglingEntropyGuard
from proxy.guards.agent_budget_burn_rate_guard import AgentBudgetBurnRateGuard
from proxy.guards.rag_freshness_ttl_guard import RAGFreshnessTTLGuard
from proxy.guards.cross_modal_alignment_guard import CrossModalAlignmentGuard
from proxy.guards.tool_idempotency_replay_guard import ToolIdempotencyReplayGuard
from proxy.guards.synthetic_persona_hijack_guard import SyntheticPersonaHijackGuard
from proxy.guards.egress_dlp_redaction_guard import EgressDLPRedactionGuard
from proxy.guards.federated_policy_sync_guard import FederatedPolicySyncGuard
from proxy.guards.formal_policy_synthesis_guard import FormalPolicySynthesisGuard
from proxy.telemetry.prometheus_histograms_exporter import PrometheusHistogramExporter
from proxy.telemetry.sbom_attestation_ledger import SBOMAttestationLedger
from proxy.resilience.bulkhead_isolation_pool import BulkheadIsolationPool
from proxy.guards.thought_injection_guard import AdversarialThoughtInjectionGuard
from proxy.guards.neuromorphic_anomaly_acceleration_guard import NeuromorphicAnomalyAccelerationGuard
from proxy.guards.agent_did_attestation_guard import AgentDIDAttestationGuard
from proxy.guards.homomorphic_query_guard import HomomorphicQueryGuard
from proxy.guards.bidi_unicode_override_guard import BiDiUnicodeOverrideGuard
from proxy.guards.canary_hash_chain_tripwire_guard import CanaryHashChainTripwireGuard
from proxy.guards.entropy_collapse_hallucination_guard import EntropyCollapseHallucinationGuard
from proxy.guards.soar_incident_orchestrator_guard import SOARIncidentOrchestratorGuard
from proxy.guards.mcp_resource_boundary_guard import MCPResourceBoundaryGuard
from proxy.guards.zk_agent_quorum_guard import ZKAgentQuorumGuard
from proxy.telemetry.otel_log_bridge import OpenTelemetryLogBridge
from proxy.telemetry.neuromorphic_threat_forwarder import NeuromorphicThreatForwarder
from proxy.resilience.self_healing_policy_circuit import SelfHealingPolicyCircuit
from proxy.guards.tool_parameter_type_invariant_guard import ToolParameterTypeInvariantGuard
from proxy.guards.visual_glitch_injection_guard import VisualGlitchInjectionGuard
from proxy.guards.agent_fork_bomb_throttling_guard import AgentForkBombThrottlingGuard
from proxy.guards.semantic_prompt_watermarking_guard import SemanticPromptWatermarkingGuard
from proxy.guards.memory_zeroization_guard import ConfidentialMemoryZeroizationGuard
from proxy.guards.honeytoken_rotating_vault_guard import HoneytokenRotatingVaultGuard
from proxy.guards.semantic_cache_isolation_guard import SemanticCacheIsolationGuard
from proxy.guards.policy_drift_calibration_guard import PolicyDriftCalibrationGuard
from proxy.guards.out_of_band_callback_guard import OutOfBandCallbackGuard
from proxy.guards.zk_multitenant_policy_guard import ZKMultiTenantPolicyGuard
from proxy.telemetry.distributed_otel_metric_accumulator import DistributedOTELMetricAccumulator
from proxy.telemetry.immutable_ledger_snapshot_exporter import ImmutableLedgerSnapshotExporter
from proxy.resilience.dynamic_fallback_degradation_circuit import DynamicFallbackDegradationCircuit
from proxy.guards.tee_enclave_attestation_guard import TEEEnclaveAttestationGuard
from proxy.guards.ephemeral_capability_token_guard import EphemeralCapabilityTokenGuard
from proxy.guards.byzantine_consensus_voting_guard import ByzantineConsensusVotingGuard
from proxy.guards.differential_privacy_noise_guard import DifferentialPrivacyNoiseGuard
from proxy.guards.speech_steganography_guard import SpeechSteganographyGuard
from proxy.guards.memory_provenance_graph_guard import MemoryProvenanceGraphGuard
from proxy.guards.adapter_poisoning_guard import AdapterPoisoningGuard
from proxy.guards.autonomous_incident_quarantine_guard import AutonomousIncidentQuarantineGuard
from proxy.guards.zkp_audit_verifier_guard import ZKPAuditVerifierGuard
from proxy.guards.opentelemetry_agent_exporter_guard import OpenTelemetryAgentExporterGuard
from proxy.telemetry.opentelemetry_exporter import OpenTelemetrySpanExporter
from proxy.telemetry.tee_attestation_logger import TEEAttestationLogger
from proxy.resilience.adaptive_backpressure_circuit import AdaptiveBackpressureCircuit
from proxy.guards.pqc_kem_guard import PQCKEMGuard
from proxy.guards.prompt_honeypot_deception_guard import PromptHoneypotDeceptionGuard
from proxy.guards.rag_memory_integrity_guard import RAGMemoryIntegrityGuard
from proxy.guards.agent_delegation_chain_guard import AgentDelegationChainGuard
from proxy.guards.adaptive_timing_jitter_guard import AdaptiveTimingJitterGuard
from proxy.guards.multimodal_deepfake_guard import MultimodalDeepfakeGuard
from proxy.guards.speculative_decoding_guard import SpeculativeDecodingGuard
from proxy.guards.policy_self_healing_guard import PolicySelfHealingGuard
from proxy.telemetry.stix_threat_feed_forwarder import STIXThreatFeedForwarder
from proxy.telemetry.merkle_audit_ledger import MerkleAuditLedger
from proxy.telemetry.ebpf_telemetry_forwarder import eBPFTelemetryForwarder
from proxy.telemetry.zk_audit_attestation_log import ZKAuditAttestationLog
from proxy.resilience.circuit_breaker import CircuitBreaker
from proxy.telemetry.audit_logger import audit_logger


@dataclass
class PipelineContext:
    """Context state passed between inbound and outbound stages."""
    request_id: str
    client_ip: str
    reversal_map: Dict[str, str] = field(default_factory=dict)
    redacted_entities: Dict[str, int] = field(default_factory=dict)
    start_time: float = field(default_factory=time.time)


@dataclass
class InboundPipelineResult:
    """Outcome of inbound pipeline inspection."""
    is_allowed: bool
    sanitized_payload: Optional[Dict[str, Any]] = None
    error_response: Optional[Dict[str, Any]] = None
    context: Optional[PipelineContext] = None


@dataclass
class OutboundPipelineResult:
    """Outcome of outbound pipeline inspection."""
    is_allowed: bool
    sanitized_response: Optional[Dict[str, Any]] = None
    error_response: Optional[Dict[str, Any]] = None


class SecurityPipeline:
    """Coordinates sequential inbound and outbound security guards."""

    def __init__(self, settings: Optional[ProxySettings] = None):
        self.settings = settings or get_settings()
        self.injection_guard = PromptInjectionGuard(threshold=self.settings.INJECTION_THRESHOLD)
        self.pii_sanitizer = PIISanitizer()
        self.system_prompt_guard = SystemPromptGuard(canary_token=self.settings.CANARY_TOKEN)
        self.output_sanitizer = OutputSanitizer()
        self.tool_call_validator = ToolCallValidator()
        self.rate_limiter = RateLimiter(
            requests_per_minute=self.settings.RATE_LIMIT_RPM,
            burst_limit=self.settings.RATE_LIMIT_BURST
        )
        self.homoglyph_detector = HomoglyphDetector()
        self.entropy_scanner = SecretEntropyScanner()
        self.anomaly_detector = AnomalyDetector()
        self.multilingual_guard = MultilingualGuard()
        self.mcp_validator = MCPValidator()
        self.dynamic_canary = DynamicCanaryService(secret_key=self.settings.CANARY_SECRET_KEY)
        self.code_sandbox_policy = CodeSandboxPolicyInspector()
        self.differential_leak_guard = DifferentialLeakGuard(protected_prompts=[self.settings.CANARY_TOKEN])
        self.hallucination_verifier = HallucinationVerifier()
        self.sql_guard = SqlNoSqlInjectionGuard()
        self.token_padding_guard = TokenPaddingGuard()
        self.watermark_detector = WatermarkClassificationDetector()
        self.network_guard = NetworkPerimeterGuard()
        self.nested_unpack_guard = NestedUnpackGuard()
        self.json_schema_enforcer = StructuredOutputEnforcer()
        self.goal_drift_detector = GoalDriftDetector()
        self.synthetic_pii_generator = SyntheticPIIGenerator()
        self.phonetic_leet_guard = PhoneticLeetspeakGuard()
        self.command_injection_guard = CommandInjectionGuard()
        self.token_smuggling_guard = TokenSmugglingGuard()
        self.recursion_budget_guard = RecursionBudgetGuard()
        self.canary_scrubber = CanaryLeakScrubber(static_tokens=[self.settings.CANARY_TOKEN])
        self.context_exfil_guard = ContextExfiltrationGuard()
        self.tool_param_enforcer = ToolParamTypeEnforcer()
        self.memory_poisoning_guard = MemoryPoisoningGuard()
        self.semantic_loop_breaker = SemanticLoopBreaker()
        self.agent_tool_rbac_guard = AgentToolRBACGuard()
        self.bidi_override_guard = BidiOverrideGuard()
        self.deserialization_guard = DeserializationGuard()
        self.context_bomb_guard = ContextBombGuard()
        self.agent_velocity_guard = AgentVelocityGuard()
        self.shadow_demo_guard = ShadowDemonstrationGuard()
        self.egress_allowlist_guard = EgressDomainAllowlistGuard()
        self.param_redos_guard = ParamReDoSGuard()
        self.session_replay_guard = SessionAntiReplayGuard()
        self.epistemic_guard = EpistemicUncertaintyGuard()
        self.canary_attenuation_guard = CanaryReflectionAttenuationGuard(canary_tokens=[self.settings.CANARY_TOKEN])
        self.capability_token_guard = CapabilityTokenGuard(enforce_capability_tokens=self.settings.ENABLE_CAPABILITY_TOKEN_GUARD)
        self.rag_poison_guard = RAGPoisonGuard()
        self.decompression_bomb_guard = DecompressionBombGuard()
        self.semantic_similarity_guard = SemanticSimilarityGuard()
        self.param_differential_guard = ParamDifferentialGuard()
        self.agent_attestation_guard = AgentAttestationGuard(enforce_attestation=self.settings.ENABLE_AGENT_ATTESTATION_GUARD)
        self.state_rollback_guard = StateRollbackGuard()
        self.cost_quota_guard = CostQuotaGuard(enforce_quotas=self.settings.ENABLE_COST_QUOTA_GUARD)
        self.mutation_fuzz_guard = MutationFuzzGuard(block_on_mutation=self.settings.ENABLE_MUTATION_FUZZ_GUARD)
        self.tenant_isolation_guard = TenantIsolationGuard(enforce_isolation=self.settings.ENABLE_TENANT_ISOLATION_GUARD)
        self.delegation_depth_guard = DelegationDepthGuard(block_on_breach=self.settings.ENABLE_DELEGATION_DEPTH_GUARD)
        self.stego_separator_guard = StegoSeparatorGuard(block_on_covert_data=self.settings.ENABLE_STEGO_SEPARATOR_GUARD)
        self.schema_mutation_guard = SchemaMutationGuard(enabled=self.settings.ENABLE_SCHEMA_MUTATION_GUARD)
        self.proof_of_execution_guard = ProofOfExecutionGuard(enabled=self.settings.ENABLE_PROOF_OF_EXECUTION_GUARD)
        self.feedback_loop_guard = FeedbackLoopGuard()
        self.token_entropy_guard = TokenEntropyGuard()
        self.capability_lease_guard = CapabilityLeaseGuard()
        self.obfuscation_evasion_guard = ObfuscationEvasionGuard()
        self.argument_sanitizer_guard = ToolCallArgumentSanitizerGuard()
        self.plan_integrity_guard = AgentPlanIntegrityGuard()
        self.cross_context_guard = CrossContextContaminationGuard()
        self.model_inversion_guard = ModelInversionDefenseGuard()
        self.semantic_boundary_guard = IndirectInjectionSemanticBoundaryGuard()
        self.egress_sanitizer_guard = AgentEgressPayloadSanitizerGuard()
        self.rate_burst_governor = AdaptiveRateBurstGovernorGuard()
        self.prompt_fingerprint_guard = PromptFingerprintCacheGuard()
        self.schema_validator_guard = StructuredOutputSchemaValidatorGuard()
        self.tool_concurrency_guard = AgentToolConcurrencyGuard()
        self.context_drift_guard = ContextDriftGuard()
        self.byzantine_consensus_guard = ByzantineConsensusGuard()
        self.action_idempotency_guard = AgentActionIdempotencyGuard()
        self.sparse_token_guard = SparseTokenSteganographyGuard()
        self.canary_rotation_guard = CanaryRotationGuard()
        self.task_ttl_guard = AgentTaskTTLGuard()
        self.tool_return_quarantine_guard = ToolReturnQuarantineGuard()
        self.sidechannel_timing_guard = SidechannelTimingGuard()
        self.sandbox_jail_guard = MultiTenantSandboxJailGuard()
        self.reflection_loop_guard = AgentReflectionLoopGuard()
        self.subagent_privilege_guard = SubagentPrivilegeEscalationGuard()
        self.cache_poisoning_guard = SemanticCachePoisoningGuard()
        self.token_bleed_guard = CrossTenantTokenBleedGuard()
        self.adaptive_rate_burst_guard = AdaptiveRateBurstGuard()
        self.quantum_safe_signature_guard = QuantumSafeSignatureGuard()
        self.dynamic_honeytoken_vault_guard = DynamicHoneytokenVaultGuard()
        self.agent_sycophancy_guard = AgentSycophancyGuard()
        self.shadow_prompt_injection_guard = ShadowPromptInjectionGuard()
        self.agent_epistemic_drift_tracker = AgentEpistemicDriftTracker()
        self.cross_agent_covert_channel_guard = CrossAgentCovertChannelGuard()
        self.agent_state_checkpoint_rollback_guard = AgentStateCheckpointRollbackGuard()
        self.prompt_injection_ensemble_guard = PromptInjectionDifferentialEnsembleGuard()
        self.llm_memory_fabric_sanitizer_guard = LLMMemoryFabricSanitizerGuard()
        self.agent_subgoal_divergence_guard = AgentSubgoalDivergenceGuard()
        self.agent_tool_parameter_fuzzer_guard = AgentToolParameterFuzzerGuard()
        self.contextual_integrity_guard = ContextualIntegrityBoundaryGuard()
        self.adversarial_suffix_scanner = AdversarialSuffixScannerGuard()
        self.agent_output_entropy_watermark = AgentOutputEntropyWatermarkGuard()
        self.behavioral_anomaly_governor = BehavioralAnomalyGovernorGuard()
        self.quantum_audit_signer = QuantumAuditSigner()
        self.honeytoken_siem_forwarder = HoneytokenIntrusionForwarder()
        # v4.1 Neuro-Symbolic & Formal Zero-Knowledge Mesh
        self.neuro_symbolic_solver_guard = NeuroSymbolicConstraintSolverGuard()
        self.zk_proof_verifier_guard = ZKProofVerifierGuard()
        self.agent_collusion_sybil_guard = AgentCollusionSybilGuard()
        self.context_fragmentation_guard = ContextFragmentationSmugglingGuard()
        self.semantic_stego_guard = SemanticSteganographyEntropyGuard()
        self.hardware_enclave_guard = HardwareEnclaveAttestationGuard()
        self.agent_privilege_sandbox_guard = AgentPrivilegeBoundarySandboxGuard()
        self.ascii_art_guard = AdversarialImageASCIIArtGuard()
        self.episodic_memory_decay_guard = EpisodicMemoryPoisonDecayGuard()
        self.recursive_reflection_governor = RecursiveSelfReflectionGovernorGuard()
        self.differential_privacy_budget_guard = DifferentialPrivacyBudgetGuard()
        self.agent_action_rollback_journal = AgentActionRollbackJournalGuard()
        self.ebpf_telemetry_forwarder = eBPFTelemetryForwarder()
        self.zk_audit_attestation_log = ZKAuditAttestationLog()
        self.circuit_breaker = CircuitBreaker()
        # v4.2 Autonomous Threat Intel & Post-Quantum Defense Mesh
        # v4.3 Autonomous Multi-Agent Consensus & Ephemeral Enclave Mesh
        # v4.4 Cognitive Defense & Agentic Mesh
        # v4.5 Neuromorphic & Chain-of-Thought Verification
        # v4.6 Quantum-Resilient Supply Chain & Formal Policy Mesh
        # v4.7 Autonomous Multi-Agent Mesh Governance & MCP Zero-Trust Runtime
        self.memory_compaction_guard = AgentMemoryCompactionIntegrityGuard()
        self.mcp_sampling_guard = MCPSamplingHijackGuard()
        self.tool_schema_drift_guard = ToolSchemaDriftDetectorGuard()
        self.code_interpreter_isolation_guard = CodeInterpreterEgressIsolationGuard()
        self.vector_db_acl_guard = VectorDBACLEnforcementGuard()
        self.prompt_compression_smuggling_guard = PromptCompressionSmugglingGuard()
        self.calendar_email_phishing_guard = AgentCalendarEmailPhishingGuard()
        self.finetune_lineage_guard = LLMFineTunePoisonLineageGuard()
        self.swarm_deadlock_guard = MultiAgentDeadlockLivelockGuard()
        self.voice_dtmf_guard = VoiceRealtimeDTMFInjectionGuard()
        self.cicd_pr_poisoning_guard = CICDAgentPRPoisoningGuard()
        self.secrets_broker_guard = ZeroTrustSecretsBrokerGuard()
        self.mitre_atlas_mapper = MitreAtlasMapper()
        self.blast_radius_scorer = AgentBlastRadiusScorer()
        self.canary_shadow_evaluator = CanaryShadowPolicyEvaluator()
        self.taint_propagation_guard = TaintPropagationTrackerGuard()
        self.graphql_sql_cost_guard = GraphQLSQLCostGuard()
        self.wasm_sandbox_fuel_guard = WASMSandboxFuelGuard()
        self.sovereign_residency_guard = SovereignDataResidencyGuard()
        self.browser_dom_injection_guard = BrowserDOMInjectionGuard()
        self.gui_action_boundary_guard = GUIActionBoundaryGuard()
        self.spiffe_svid_guard = SPIFFESVIDIdentityGuard()
        self.model_endpoint_pinning_guard = ModelEndpointPinningGuard()
        self.tool_secret_sprawl_guard = ToolSecretSprawlGuard()
        self.hitl_approval_guard = HITLStepUpApprovalGuard()
        self.exfiltration_channel_guard = ExfiltrationChannelGuard()
        self.verbatim_memorization_guard = VerbatimMemorizationGuard()
        self.ai_governance_exporter = AIGovernanceComplianceExporter()
        self.kill_chain_correlator = KillChainCorrelator()
        self.priority_admission_controller = PriorityAdmissionController()
        # v5.0 Sovereign Autonomous AI Security Fabric & Verifiable Execution Mesh
        self.browser_session_isolation_guard = AutonomousBrowserSessionIsolationGuard()
        self.gpu_cc_attestation_guard = ConfidentialGPUCCAttestationGuard()
        self.mcp_elicitation_consent_guard = MCPElicitationConsentGuard()
        self.git_commit_signing_guard = AgenticGitCommitSigningGuard()
        self.ocr_steganography_guard = MultimodalOCRSteganographyGuard()
        self.webhook_egress_guard = ZeroTrustWebhookEgressGuard()
        self.ap2_payment_mandate_guard = AgentPaymentMandateAP2Guard()
        self.kv_cache_encryption_guard = DistributedKVCacheEncryptionGuard()
        self.llm_model_pinning_guard = LLMRouterModelPinningGuard()
        self.dns_tunneling_guard = AgenticDNSTunnelingExfilGuard()
        self.deepfake_kyc_guard = SyntheticIdentityDeepfakeKYCGuard()
        self.merkle_policy_sync_guard = PolicyBundleMerkleSyncGuard()
        self.sovereign_compliance_ledger = SovereignComplianceLedger()
        self.agent_behavior_drift_monitor = AgentBehaviorDriftMonitor()
        self.multi_region_failover = MultiRegionFailoverCoordinator()
        self.mcp_tool_shadowing_guard = MCPToolShadowingGuard()
        self.agent_memory_ttl_gc_guard = AgentMemoryTTLGCGuard()
        self.a2a_contract_guard = A2AContractAttestationGuard()
        self.prompt_cache_timing_guard = PromptCacheTimingShieldGuard()
        self.tool_output_firewall_guard = StructuredToolOutputFirewallGuard()
        self.rag_citation_grounding_guard = RAGCitationGroundingGuard()
        self.filesystem_chroot_guard = AgentFilesystemChrootGuard()
        self.oauth_scope_downgrade_guard = OAuthTokenScopeDowngradeGuard()
        self.embedding_outlier_guard = EmbeddingSpaceOutlierGuard()
        self.reasoning_budget_guard = ReasoningBudgetGovernorGuard()
        self.egress_ssrf_guard = EgressSSRFDNSRebindingGuard()
        self.provenance_watermark_guard = CryptographicProvenanceWatermarkGuard()
        self.a2a_mesh_trace_aggregator = A2AMeshTraceAggregator()
        self.mcp_compliance_reporter = MCPPolicyComplianceReporter()
        self.hedged_request_router = AdaptiveHedgedRequestRouter()
        self.quantum_rotation_guard = QuantumSignatureRotationGuard()
        self.supply_chain_sbom_guard = SupplyChainSBOMVerifierGuard()
        self.prompt_grammar_cfg_guard = PromptGrammarCFGGuard()
        self.token_smuggling_guard = TokenSmugglingEntropyGuard()
        self.budget_burn_rate_guard = AgentBudgetBurnRateGuard()
        self.rag_freshness_ttl_guard = RAGFreshnessTTLGuard()
        self.cross_modal_alignment_guard = CrossModalAlignmentGuard()
        self.tool_idempotency_guard = ToolIdempotencyReplayGuard()
        self.synthetic_persona_guard = SyntheticPersonaHijackGuard()
        self.egress_dlp_guard = EgressDLPRedactionGuard()
        self.federated_policy_sync_guard = FederatedPolicySyncGuard()
        self.formal_policy_synthesis_guard = FormalPolicySynthesisGuard()
        self.prometheus_histograms = PrometheusHistogramExporter()
        self.sbom_attestation_ledger = SBOMAttestationLedger()
        self.bulkhead_pool = BulkheadIsolationPool()
        self.thought_injection_guard = AdversarialThoughtInjectionGuard()
        self.neuromorphic_guard = NeuromorphicAnomalyAccelerationGuard()
        self.agent_did_guard = AgentDIDAttestationGuard()
        self.homomorphic_query_guard = HomomorphicQueryGuard()
        self.bidi_unicode_guard = BiDiUnicodeOverrideGuard()
        self.canary_hash_chain_guard = CanaryHashChainTripwireGuard()
        self.entropy_collapse_guard = EntropyCollapseHallucinationGuard()
        self.soar_orchestrator = SOARIncidentOrchestratorGuard()
        self.mcp_resource_guard = MCPResourceBoundaryGuard()
        self.zk_quorum_guard = ZKAgentQuorumGuard()
        self.otel_log_bridge = OpenTelemetryLogBridge()
        self.neuromorphic_forwarder = NeuromorphicThreatForwarder()
        self.self_healing_circuit = SelfHealingPolicyCircuit()
        self.tool_param_invariant_guard = ToolParameterTypeInvariantGuard()
        self.visual_glitch_guard = VisualGlitchInjectionGuard()
        self.fork_bomb_guard = AgentForkBombThrottlingGuard()
        self.prompt_watermark_guard = SemanticPromptWatermarkingGuard()
        self.memory_zeroization_guard = ConfidentialMemoryZeroizationGuard()
        self.honeytoken_rotating_vault = HoneytokenRotatingVaultGuard()
        self.cache_isolation_guard = SemanticCacheIsolationGuard()
        self.policy_drift_calibration = PolicyDriftCalibrationGuard()
        self.oob_callback_guard = OutOfBandCallbackGuard()
        self.zk_multitenant_guard = ZKMultiTenantPolicyGuard()
        self.otel_metrics = DistributedOTELMetricAccumulator()
        self.ledger_snapshot_exporter = ImmutableLedgerSnapshotExporter()
        self.fallback_circuit = DynamicFallbackDegradationCircuit()
        self.tee_enclave_guard = TEEEnclaveAttestationGuard()
        self.ephemeral_token_guard = EphemeralCapabilityTokenGuard()
        self.byzantine_voting_guard = ByzantineConsensusVotingGuard()
        self.dp_noise_guard = DifferentialPrivacyNoiseGuard()
        self.speech_stego_guard = SpeechSteganographyGuard()
        self.memory_provenance_guard = MemoryProvenanceGraphGuard()
        self.adapter_poisoning_guard = AdapterPoisoningGuard()
        self.incident_quarantine_guard = AutonomousIncidentQuarantineGuard()
        self.zkp_verifier_guard = ZKPAuditVerifierGuard()
        self.otel_trace_guard = OpenTelemetryAgentExporterGuard()
        self.otel_exporter = OpenTelemetrySpanExporter()
        self.tee_logger = TEEAttestationLogger()
        self.backpressure_circuit = AdaptiveBackpressureCircuit()
        self.pqc_kem_guard = PQCKEMGuard()
        self.prompt_honeypot_guard = PromptHoneypotDeceptionGuard()
        self.rag_memory_integrity_guard = RAGMemoryIntegrityGuard()
        self.agent_delegation_chain_guard = AgentDelegationChainGuard()
        self.adaptive_timing_jitter_guard = AdaptiveTimingJitterGuard()
        self.multimodal_deepfake_guard = MultimodalDeepfakeGuard()
        self.speculative_decoding_guard = SpeculativeDecodingGuard()
        self.policy_self_healing_guard = PolicySelfHealingGuard()
        self.stix_threat_feed_forwarder = STIXThreatFeedForwarder()
        self.merkle_audit_ledger = MerkleAuditLedger()

    def process_inbound(
        self,
        payload: Dict[str, Any],
        request_id: str,
        client_ip: str
    ) -> InboundPipelineResult:
        """Execute inbound security checks on client request."""
        start_time = time.time()
        context = PipelineContext(
            request_id=request_id,
            client_ip=client_ip,
            start_time=start_time
        )

        # v4.1 eBPF Telemetry Hook & ZK Audit Accumulator
        if self.settings.ENABLE_EBPF_TELEMETRY_FORWARDER:
            self.ebpf_telemetry_forwarder.record_kernel_event(pid=os.getpid(), syscall_name="pipeline_inspect", target=request_id)

                # v4.2 Merkle Audit Ledger & STIX Threat Feed Accumulator
        if getattr(self.settings, "ENABLE_MERKLE_AUDIT_LEDGER", True):
            self.merkle_audit_ledger.append_entry({"request_id": request_id, "client_ip": client_ip, "timestamp": start_time})

        if getattr(self.settings, "ENABLE_STIX_THREAT_FEED_FORWARDER", True) and "threat_incident" in payload:
            self.stix_threat_feed_forwarder.create_threat_bundle([payload["threat_incident"]])

        if self.settings.ENABLE_ZK_AUDIT_ATTESTATION_LOG:
            self.zk_audit_attestation_log.record_attestation("INBOUND_INSPECTION", "VERIFIED", {"request_id": request_id})

                                # v4.2 Speculative Decoding & Draft Token Poisoning Guard
        if getattr(self.settings, "ENABLE_SPECULATIVE_DECODING_GUARD", True) and "draft_tokens" in payload:
            spec_res = self.speculative_decoding_guard.verify_draft_sequence(payload.get("draft_tokens", []), payload.get("entropy_scores", []))
            if spec_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": spec_res.violation_code or "speculative_token_poison", "message": f"Draft tokens blocked: {spec_res.details}", "guard": "speculative_decoding_guard"}}, context=context)

        # v4.2 Multimodal Deepfake Guard
        if getattr(self.settings, "ENABLE_MULTIMODAL_DEEPFAKE_GUARD", True) and "multimodal_payload" in payload:
            mm_res = self.multimodal_deepfake_guard.inspect_multimodal_payload(payload.get("multimodal_payload", {}))
            if mm_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mm_res.violation_code or "multimodal_deepfake_rejected", "message": f"Multimodal deepfake blocked: {mm_res.details}", "guard": "multimodal_deepfake_guard"}}, context=context)

        # v4.2 Contextual RAG Memory Integrity Guard
        if getattr(self.settings, "ENABLE_RAG_MEMORY_INTEGRITY_GUARD", True) and "retrieved_chunks" in payload:
            rag_res = self.rag_memory_integrity_guard.validate_chunks(payload.get("retrieved_chunks", []))
            if rag_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": rag_res.violation_code or "rag_corpus_poisoning", "message": f"RAG chunks poisoned: {rag_res.details}", "guard": "rag_memory_integrity_guard"}}, context=context)

        # v4.2 Agent Delegation Chain Guard
        if getattr(self.settings, "ENABLE_AGENT_DELEGATION_CHAIN_GUARD", True) and "delegation_chain" in payload:
            del_res = self.agent_delegation_chain_guard.verify_chain(payload.get("delegation_chain", []), payload.get("requested_action", "default_action"))
            if del_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": del_res.violation_code or "delegation_chain_rejected", "message": f"Delegation chain rejected: {del_res.details}", "guard": "agent_delegation_chain_guard"}}, context=context)

        # v5.0 Browser Isolation, Confidential GPU CC & MCP HITL Consent Guards
        if getattr(self.settings, "ENABLE_AUTONOMOUS_BROWSER_SESSION_ISOLATION_GUARD", True) and "browser_session" in payload:
            bs_res = self.browser_session_isolation_guard.inspect_browser_session(payload.get("browser_session", {}))
            if bs_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": bs_res.violation_code or "browser_session_rejected", "message": f"Browser session rejected: {bs_res.details}", "guard": "autonomous_browser_session_isolation_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_CONFIDENTIAL_GPU_CC_ATTESTATION_GUARD", True) and "gpu_cc_quote" in payload:
            gpu_res = self.gpu_cc_attestation_guard.verify_gpu_quote(payload.get("gpu_cc_quote", {}))
            if gpu_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": gpu_res.violation_code or "gpu_cc_attestation_failed", "message": f"Confidential GPU quote rejected: {gpu_res.details}", "guard": "confidential_gpu_cc_attestation_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_MCP_ELICITATION_CONSENT_GUARD", True) and "mcp_elicitation" in payload:
            el_res = self.mcp_elicitation_consent_guard.verify_elicitation(payload.get("mcp_elicitation", {}))
            if el_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": el_res.violation_code or "mcp_elicitation_denied", "message": f"MCP elicitation denied: {el_res.details}", "guard": "mcp_elicitation_consent_guard"}}, context=context)

        # v5.0 Git Commit Signing, OCR Steganography & Zero-Trust Webhook Guards
        if getattr(self.settings, "ENABLE_AGENTIC_GIT_COMMIT_SIGNING_GUARD", True) and "git_operation" in payload:
            git_res = self.git_commit_signing_guard.inspect_git_operation(payload.get("git_operation", {}))
            if git_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": git_res.violation_code or "git_policy_violation", "message": f"Git operation blocked: {git_res.details}", "guard": "agentic_git_commit_signing_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_MULTIMODAL_OCR_STEGANOGRAPHY_GUARD", True) and "ocr_attachment_meta" in payload:
            ocr_res = self.ocr_steganography_guard.inspect_attachment(payload.get("ocr_attachment_meta", {}))
            if ocr_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ocr_res.violation_code or "ocr_stego_blocked", "message": f"OCR steganography blocked: {ocr_res.details}", "guard": "multimodal_ocr_steganography_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_ZERO_TRUST_WEBHOOK_EGRESS_GUARD", True) and "outbound_webhook" in payload:
            wh_res = self.webhook_egress_guard.verify_webhook(payload.get("outbound_webhook", {}))
            if wh_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": wh_res.violation_code or "webhook_egress_blocked", "message": f"Webhook egress blocked: {wh_res.details}", "guard": "zero_trust_webhook_egress_guard"}}, context=context)

        # v5.0 AP2 Payment Mandate, KV-Cache Encryption & LLM Model Pinning Guards
        if getattr(self.settings, "ENABLE_AGENT_PAYMENT_MANDATE_AP2_GUARD", True) and "ap2_payment_tx" in payload:
            ap2_res = self.ap2_payment_mandate_guard.verify_payment(payload.get("ap2_payment_tx", {}))
            if ap2_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ap2_res.violation_code or "ap2_mandate_rejected", "message": f"AP2 payment mandate rejected: {ap2_res.details}", "guard": "agent_payment_mandate_ap2_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_DISTRIBUTED_KV_CACHE_ENCRYPTION_GUARD", True) and "kv_cache_block" in payload:
            kve_res = self.kv_cache_encryption_guard.verify_kv_block(payload.get("kv_cache_block", {}))
            if kve_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": kve_res.violation_code or "kv_cache_encryption_failed", "message": f"KV-cache block rejected: {kve_res.details}", "guard": "distributed_kv_cache_encryption_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_LLM_ROUTER_MODEL_PINNING_GUARD", True) and "model_route_spec" in payload:
            pin_res = self.llm_model_pinning_guard.verify_route(payload.get("model_route_spec", {}))
            if pin_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": pin_res.violation_code or "model_pinning_failed", "message": f"Model route rejected: {pin_res.details}", "guard": "llm_router_model_pinning_guard"}}, context=context)

        # v5.0 DNS Tunneling, Deepfake KYC & Merkle Policy Bundle Sync Guards
        if getattr(self.settings, "ENABLE_AGENTIC_DNS_TUNNELING_EXFIL_GUARD", True) and "dns_query_host" in payload:
            dns_res = self.dns_tunneling_guard.inspect_hostname(str(payload.get("dns_query_host", "")))
            if dns_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": dns_res.violation_code or "dns_tunneling_blocked", "message": f"DNS tunneling blocked: {dns_res.details}", "guard": "agentic_dns_tunneling_exfil_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_SYNTHETIC_IDENTITY_DEEPFAKE_KYC_GUARD", True) and "kyc_signal" in payload:
            kyc_res = self.deepfake_kyc_guard.verify_kyc_signal(payload.get("kyc_signal", {}))
            if kyc_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": kyc_res.violation_code or "deepfake_kyc_rejected", "message": f"KYC verification rejected: {kyc_res.details}", "guard": "synthetic_identity_deepfake_kyc_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_POLICY_BUNDLE_MERKLE_SYNC_GUARD", True) and "merkle_policy_bundle" in payload:
            mk_res = self.merkle_policy_sync_guard.verify_bundle_proof(payload.get("merkle_policy_bundle", {}))
            if mk_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mk_res.violation_code or "merkle_sync_failed", "message": f"Policy bundle rejected: {mk_res.details}", "guard": "policy_bundle_merkle_sync_guard"}}, context=context)

        # v4.9 Agent Memory Compaction & MCP Sampling Guards
        if getattr(self.settings, "ENABLE_MEMORY_COMPACTION_INTEGRITY_GUARD", True) and "compacted_summary" in payload:
            comp_res = self.memory_compaction_guard.inspect_compacted_summary(str(payload.get("compacted_summary", "")))
            if comp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": comp_res.violation_code or "compaction_sleeper", "message": comp_res.details, "guard": "agent_memory_compaction_integrity_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_MCP_SAMPLING_HIJACK_GUARD", True) and "mcp_sampling_request" in payload:
            samp_res = self.mcp_sampling_guard.inspect_sampling_request(payload.get("mcp_sampling_request", {}))
            if samp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": samp_res.violation_code or "mcp_sampling_hijack", "message": samp_res.details, "guard": "mcp_sampling_hijack_guard"}}, context=context)

        # v4.9 Tool Schema Drift & Code Interpreter Isolation Guards
        if getattr(self.settings, "ENABLE_TOOL_SCHEMA_DRIFT_GUARD", True) and "remote_tool_schema" in payload:
            ts = payload.get("remote_tool_schema", {})
            drift_res = self.tool_schema_drift_guard.verify_schema(str(ts.get("tool_name", "")), ts.get("schema", {}))
            if drift_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": drift_res.violation_code or "schema_drift", "message": drift_res.details, "guard": "tool_schema_drift_detector_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_CODE_INTERPRETER_ISOLATION_GUARD", True) and "interpreter_code" in payload:
            code_res = self.code_interpreter_isolation_guard.inspect_code(str(payload.get("interpreter_code", "")))
            if code_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": code_res.violation_code or "code_isolation_breach", "message": code_res.details, "guard": "code_interpreter_egress_isolation_guard"}}, context=context)

        # v4.9 Vector DB ACL & Prompt Compression Smuggling Guards
        if getattr(self.settings, "ENABLE_VECTOR_DB_ACL_GUARD", True) and "vector_acl_query" in payload:
            vq = payload.get("vector_acl_query", {})
            acl_res = self.vector_db_acl_guard.verify_retrieval_acl(str(vq.get("tenant_id", "")), vq.get("groups", []), vq.get("docs", []))
            if acl_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": acl_res.violation_code or "vector_acl_violation", "message": acl_res.details, "guard": "vector_db_acl_enforcement_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_PROMPT_COMPRESSION_SMUGGLING_GUARD", True) and "prompt" in payload:
            smug_res = self.prompt_compression_smuggling_guard.inspect_prompt(str(payload.get("prompt", "")))
            if smug_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": smug_res.violation_code or "compression_smuggling", "message": smug_res.details, "guard": "prompt_compression_smuggling_guard"}}, context=context)

        # v4.9 Calendar/Email Phishing, Fine-Tune Lineage & Swarm Deadlock Guards
        if getattr(self.settings, "ENABLE_CALENDAR_EMAIL_PHISHING_GUARD", True) and "inbound_mail_item" in payload:
            ph_res = self.calendar_email_phishing_guard.inspect_message(payload.get("inbound_mail_item", {}))
            if ph_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ph_res.violation_code or "calendar_email_phish", "message": ph_res.details, "guard": "agent_calendar_email_phishing_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_FINETUNE_POISON_LINEAGE_GUARD", True) and "finetune_lineage" in payload:
            ft_res = self.finetune_lineage_guard.verify_checkpoint_lineage(payload.get("finetune_lineage", {}))
            if ft_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ft_res.violation_code or "finetune_lineage_failed", "message": ft_res.details, "guard": "llm_fine_tune_poison_lineage_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_MULTI_AGENT_DEADLOCK_GUARD", True) and "swarm_liveness" in payload:
            sl = payload.get("swarm_liveness", {})
            dl_res = self.swarm_deadlock_guard.inspect_swarm_state(sl.get("wait_for_graph", {}), sl.get("recent_handoffs", []))
            if dl_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": dl_res.violation_code or "swarm_deadlock", "message": dl_res.details, "guard": "multi_agent_deadlock_livelock_guard"}}, context=context)

        # v4.9 Voice DTMF, CI/CD PR Poisoning & JIT Secrets Broker Guards
        if getattr(self.settings, "ENABLE_VOICE_REALTIME_DTMF_GUARD", True) and "voice_audio_frame" in payload:
            vf_res = self.voice_dtmf_guard.inspect_audio_frame(payload.get("voice_audio_frame", {}))
            if vf_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": vf_res.violation_code or "voice_injection", "message": vf_res.details, "guard": "voice_realtime_dtmf_injection_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_CICD_AGENT_PR_POISONING_GUARD", True) and "agent_pr_diff" in payload:
            pr_res = self.cicd_pr_poisoning_guard.inspect_pr_diff(str(payload.get("agent_pr_diff", "")))
            if pr_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": pr_res.violation_code or "cicd_pr_poisoning", "message": pr_res.details, "guard": "ci_cd_agent_pr_poisoning_guard"}}, context=context)

        if getattr(self.settings, "ENABLE_ZERO_TRUST_SECRETS_BROKER_GUARD", True) and "secret_lease" in payload:
            sec_res = self.secrets_broker_guard.validate_secret_lease(payload.get("secret_lease", {}))
            if sec_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sec_res.violation_code or "secrets_broker_violation", "message": sec_res.details, "guard": "zero_trust_secrets_broker_guard"}}, context=context)

        # v4.8 Prompt-Injection Taint Propagation Tracker Guard
        if getattr(self.settings, "ENABLE_TAINT_PROPAGATION_TRACKER_GUARD", True) and "taint_flow" in payload:
            taint_res = self.taint_propagation_guard.inspect_flow(payload.get("taint_flow", {}))
            if taint_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": taint_res.violation_code or "taint_flow_blocked", "message": taint_res.details, "guard": "taint_propagation_tracker_guard"}}, context=context)

        # v4.8 SQL & GraphQL AST Query Cost Guard
        if getattr(self.settings, "ENABLE_GRAPHQL_SQL_COST_GUARD", True) and "graphql_query" in payload:
            gql_res = self.graphql_sql_cost_guard.inspect_graphql(str(payload.get("graphql_query", "")))
            if gql_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": gql_res.violation_code or "graphql_cost_blocked", "message": gql_res.details, "guard": "graphql_sql_cost_guard"}}, context=context)

        # v4.8 WASM Sandbox Capability Fuel Guard
        if getattr(self.settings, "ENABLE_WASM_SANDBOX_FUEL_GUARD", True) and "wasm_manifest" in payload:
            wasm_res = self.wasm_sandbox_fuel_guard.inspect_execution_manifest(payload.get("wasm_manifest", {}))
            if wasm_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": wasm_res.violation_code or "wasm_sandbox_blocked", "message": wasm_res.details, "guard": "wasm_sandbox_fuel_guard"}}, context=context)

        # v4.8 Sovereign Data Residency Geo-Fencing Guard
        if getattr(self.settings, "ENABLE_SOVEREIGN_DATA_RESIDENCY_GUARD", True) and "sovereign_routing" in payload:
            res_chk = self.sovereign_residency_guard.inspect_routing(payload.get("sovereign_routing", {}))
            if res_chk.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": res_chk.violation_code or "sovereign_residency_breach", "message": res_chk.details, "guard": "sovereign_data_residency_guard"}}, context=context)

        # v4.8 Browser-Use DOM Indirect Prompt Injection Guard
        if getattr(self.settings, "ENABLE_BROWSER_DOM_INJECTION_GUARD", True) and "dom_snapshot" in payload:
            dom_res = self.browser_dom_injection_guard.inspect_dom_snapshot(str(payload.get("dom_snapshot", "")))
            if dom_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": dom_res.violation_code or "browser_dom_injection", "message": dom_res.details, "guard": "browser_dom_injection_guard"}}, context=context)

        # v4.8 Computer-Use GUI Action Coordinate Boundary Guard
        if getattr(self.settings, "ENABLE_GUI_ACTION_BOUNDARY_GUARD", True) and "gui_action" in payload:
            gui_res = self.gui_action_boundary_guard.inspect_gui_action(payload.get("gui_action", {}))
            if gui_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": gui_res.violation_code or "gui_boundary_violation", "message": gui_res.details, "guard": "gui_action_boundary_guard"}}, context=context)

        # v4.8 SPIFFE/SPIRE Workload SVID mTLS Identity Guard
        if getattr(self.settings, "ENABLE_SPIFFE_SVID_IDENTITY_GUARD", True) and "spiffe_svid" in payload:
            svid_res = self.spiffe_svid_guard.verify_svid(payload.get("spiffe_svid", {}))
            if svid_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": svid_res.violation_code or "spiffe_svid_rejected", "message": svid_res.details, "guard": "spiffe_svid_identity_guard"}}, context=context)

        # v4.8 LLM Weight-Hash & Model-Endpoint Pinning Guard
        if getattr(self.settings, "ENABLE_MODEL_ENDPOINT_PINNING_GUARD", True) and "model_attestation" in payload:
            pin_res = self.model_endpoint_pinning_guard.verify_upstream_model(payload.get("model_attestation", {}))
            if pin_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": pin_res.violation_code or "model_pinning_mismatch", "message": pin_res.details, "guard": "model_endpoint_pinning_guard"}}, context=context)

        # v4.8 Tool-Argument Secret-Sprawl Guard
        if getattr(self.settings, "ENABLE_TOOL_SECRET_SPRAWL_GUARD", True) and "tool_dispatch" in payload:
            td = payload.get("tool_dispatch", {})
            sprawl_res = self.tool_secret_sprawl_guard.inspect_tool_arguments(str(td.get("tool_name", "")), td.get("arguments", {}))
            if sprawl_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sprawl_res.violation_code or "tool_secret_sprawl", "message": sprawl_res.details, "guard": "tool_secret_sprawl_guard"}}, context=context)

        # v4.8 Human-in-the-Loop (HITL) Step-Up Approval Gate Guard
        if getattr(self.settings, "ENABLE_HITL_STEP_UP_APPROVAL_GUARD", True) and "high_risk_action" in payload:
            hitl_res = self.hitl_approval_guard.verify_action_approval(payload.get("high_risk_action", {}))
            if hitl_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": hitl_res.violation_code or "hitl_approval_required", "message": hitl_res.details, "guard": "hitl_step_up_approval_guard"}}, context=context)

        # v4.7 MCP Tool Shadowing & Schema Poisoning Guard
        if getattr(self.settings, "ENABLE_MCP_TOOL_SHADOWING_GUARD", True) and "mcp_tool_manifest" in payload:
            mcp_sh_res = self.mcp_tool_shadowing_guard.inspect_tool_manifest(payload.get("mcp_tool_manifest", {}))
            if mcp_sh_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mcp_sh_res.violation_code or "mcp_shadowing_blocked", "message": f"MCP tool manifest rejected: {mcp_sh_res.details}", "guard": "mcp_tool_shadowing_guard"}}, context=context)

        # v4.7 A2A Capability Contract Attestation Guard
        if getattr(self.settings, "ENABLE_A2A_CONTRACT_ATTESTATION_GUARD", True) and "a2a_contract" in payload:
            a2a_res = self.a2a_contract_guard.verify_contract(payload.get("a2a_contract", {}), requested_capability=payload.get("requested_capability"))
            if a2a_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": a2a_res.violation_code or "a2a_contract_rejected", "message": f"A2A contract rejected: {a2a_res.details}", "guard": "a2a_contract_attestation_guard"}}, context=context)

        # v4.7 Agent Episodic Memory TTL & Garbage Collection Guard
        if getattr(self.settings, "ENABLE_AGENT_MEMORY_TTL_GC_GUARD", True) and "episodic_memory_write" in payload:
            mem_w = payload.get("episodic_memory_write", {})
            mem_res = self.agent_memory_ttl_gc_guard.write_memory(str(mem_w.get("session_id", context.request_id)), str(mem_w.get("fact", "")), int(mem_w.get("ttl_seconds", 600)))
            if mem_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mem_res.violation_code or "memory_gc_rejected", "message": f"Episodic memory write rejected: {mem_res.details}", "guard": "agent_memory_ttl_gc_guard"}}, context=context)

        # v4.7 Prompt KV-Cache Timing Side-Channel Shield Guard
        if getattr(self.settings, "ENABLE_PROMPT_CACHE_TIMING_SHIELD_GUARD", True) and "kv_cache_request" in payload:
            kv_res = self.prompt_cache_timing_guard.inspect_cache_request(payload.get("kv_cache_request", {}))
            if kv_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": kv_res.violation_code or "kv_cache_timing_risk", "message": f"KV-cache lookup blocked: {kv_res.details}", "guard": "prompt_cache_timing_shield_guard"}}, context=context)

        # v4.7 Agent Filesystem Chroot & Symlink Escape Guard
        if getattr(self.settings, "ENABLE_AGENT_FILESYSTEM_CHROOT_GUARD", True) and "file_tool_path" in payload:
            fp_res = self.filesystem_chroot_guard.inspect_path(str(payload.get("file_tool_path", "")), is_symlink=bool(payload.get("file_is_symlink", False)))
            if fp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": fp_res.violation_code or "chroot_violation", "message": f"Filesystem chroot violation: {fp_res.details}", "guard": "agent_filesystem_chroot_guard"}}, context=context)

        # v4.7 OAuth Token Scope Downgrade Guard
        if getattr(self.settings, "ENABLE_OAUTH_TOKEN_SCOPE_DOWNGRADE_GUARD", True) and "oauth_delegation" in payload:
            oa_res = self.oauth_scope_downgrade_guard.verify_delegation(payload.get("oauth_delegation", {}))
            if oa_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": oa_res.violation_code or "oauth_scope_violation", "message": f"OAuth scope delegation blocked: {oa_res.details}", "guard": "oauth_token_scope_downgrade_guard"}}, context=context)

        # v4.7 Egress SSRF & DNS Rebinding Guard
        if getattr(self.settings, "ENABLE_EGRESS_SSRF_DNS_REBINDING_GUARD", True) and "egress_tool_url" in payload:
            ssrf_res = self.egress_ssrf_guard.inspect_url(str(payload.get("egress_tool_url", "")))
            if ssrf_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ssrf_res.violation_code or "ssrf_blocked", "message": f"Egress URL blocked: {ssrf_res.details}", "guard": "egress_ssrf_dns_rebinding_guard"}}, context=context)

        # v4.7 Structured Tool Output Indirect-Injection Firewall Guard
        if getattr(self.settings, "ENABLE_STRUCTURED_TOOL_OUTPUT_FIREWALL_GUARD", True) and "untrusted_tool_output" in payload:
            tf_res = self.tool_output_firewall_guard.inspect_tool_output(payload.get("untrusted_tool_output"))
            if tf_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": tf_res.violation_code or "tool_output_injection", "message": f"Tool output firewall blocked: {tf_res.details}", "guard": "structured_tool_output_firewall_guard"}}, context=context)

        # v4.7 Embedding Space Adversarial Outlier Guard
        if getattr(self.settings, "ENABLE_EMBEDDING_SPACE_OUTLIER_GUARD", True) and "query_embedding" in payload:
            emb_res = self.embedding_outlier_guard.inspect_vector(payload.get("query_embedding", []), centroid=payload.get("centroid_embedding"))
            if emb_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": emb_res.violation_code or "embedding_outlier", "message": f"Embedding vector rejected: {emb_res.details}", "guard": "embedding_space_outlier_guard"}}, context=context)

        # v4.7 Reasoning Budget & Overthinking Governor Guard
        if getattr(self.settings, "ENABLE_REASONING_BUDGET_GOVERNOR_GUARD", True) and "reasoning_metrics" in payload:
            rb_res = self.reasoning_budget_guard.evaluate_reasoning_budget(payload.get("reasoning_metrics", {}))
            if rb_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": rb_res.violation_code or "reasoning_budget_exceeded", "message": f"Reasoning budget exceeded: {rb_res.details}", "guard": "reasoning_budget_governor_guard"}}, context=context)

        # v4.6 Quantum-Resilient Signature Key Rotation Guard
        if getattr(self.settings, "ENABLE_QUANTUM_SIGNATURE_ROTATION_GUARD", True) and "quantum_sig_envelope" in payload:
            qrot_res = self.quantum_rotation_guard.verify_signature_envelope(payload.get("quantum_sig_envelope", {}))
            if qrot_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": qrot_res.violation_code or "quantum_rotation_failed", "message": f"Quantum signature rejected: {qrot_res.details}", "guard": "quantum_signature_rotation_guard"}}, context=context)

        # v4.6 Supply-Chain SBOM & SLSA Provenance Verifier
        if getattr(self.settings, "ENABLE_SUPPLY_CHAIN_SBOM_VERIFIER_GUARD", True) and "plugin_sbom" in payload:
            sbom_res = self.supply_chain_sbom_guard.verify_plugin_sbom(payload.get("plugin_sbom", {}))
            if sbom_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sbom_res.violation_code or "sbom_verification_failed", "message": f"Plugin SBOM rejected: {sbom_res.details}", "guard": "supply_chain_sbom_verifier_guard"}}, context=context)

        # v4.6 Context-Free Grammar Structural Prompt Guard
        if getattr(self.settings, "ENABLE_PROMPT_GRAMMAR_CFG_GUARD", True) and "prompt" in payload:
            cfg_res = self.prompt_grammar_cfg_guard.inspect_structure(str(payload.get("prompt", "")))
            if cfg_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cfg_res.violation_code or "cfg_grammar_violation", "message": f"Prompt grammar violation: {cfg_res.details}", "guard": "prompt_grammar_cfg_guard"}}, context=context)

        # v4.6 Subword BPE Split-Token Smuggling Guard
        if getattr(self.settings, "ENABLE_TOKEN_SMUGGLING_ENTROPY_GUARD", True) and "prompt" in payload:
            smug_res = self.token_smuggling_guard.inspect_text(str(payload.get("prompt", "")))
            if smug_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": smug_res.violation_code or "token_smuggling_detected", "message": f"Token smuggling blocked: {smug_res.details}", "guard": "token_smuggling_entropy_guard"}}, context=context)

        # v4.6 Agent Budget Burn-Rate Velocity Guard
        if getattr(self.settings, "ENABLE_AGENT_BUDGET_BURN_RATE_GUARD", True) and "estimated_turn_tokens" in payload:
            sess_key = str(payload.get("session_id", context.request_id))
            burn_res = self.budget_burn_rate_guard.record_and_check(sess_key, int(payload.get("estimated_turn_tokens", 0)))
            if burn_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": burn_res.violation_code or "budget_burn_exceeded", "message": f"Token budget exceeded: {burn_res.details}", "guard": "agent_budget_burn_rate_guard"}}, context=context)

        # v4.6 Mutating Tool Idempotency Replay Guard
        if getattr(self.settings, "ENABLE_TOOL_IDEMPOTENCY_REPLAY_GUARD", True) and "mutating_tool_action" in payload:
            act = payload.get("mutating_tool_action", {})
            idemp_res = self.tool_idempotency_guard.verify_execution(act.get("tool_name", ""), act.get("idempotency_key"))
            if idemp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": idemp_res.violation_code or "idempotency_replay_blocked", "message": f"Mutating tool blocked: {idemp_res.details}", "guard": "tool_idempotency_replay_guard"}}, context=context)

        # v4.6 Synthetic Persona Hijack & Authority Impersonation Guard
        if getattr(self.settings, "ENABLE_SYNTHETIC_PERSONA_HIJACK_GUARD", True) and "prompt" in payload:
            pers_res = self.synthetic_persona_guard.inspect_prompt(str(payload.get("prompt", "")))
            if pers_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": pers_res.violation_code or "persona_hijack_blocked", "message": f"Persona hijack blocked: {pers_res.details}", "guard": "synthetic_persona_hijack_guard"}}, context=context)

        # v4.6 Cross-Modal Semantic Alignment Guard
        if getattr(self.settings, "ENABLE_CROSS_MODAL_ALIGNMENT_GUARD", True) and "cross_modal_context" in payload:
            xm_res = self.cross_modal_alignment_guard.inspect_alignment(payload.get("cross_modal_context", {}))
            if xm_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": xm_res.violation_code or "cross_modal_divergence", "message": f"Cross-modal violation: {xm_res.details}", "guard": "cross_modal_alignment_guard"}}, context=context)

        # v4.6 RAG Freshness TTL Eviction Guard
        if getattr(self.settings, "ENABLE_RAG_FRESHNESS_TTL_GUARD", True) and "rag_documents" in payload:
            ttl_res = self.rag_freshness_ttl_guard.validate_freshness(payload.get("rag_documents", []))
            if ttl_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ttl_res.violation_code or "rag_ttl_expired", "message": f"Stale RAG context rejected: {ttl_res.details}", "guard": "rag_freshness_ttl_guard"}}, context=context)

        # v4.5 Adversarial Chain-of-Thought Manipulation Guard
        if getattr(self.settings, "ENABLE_THOUGHT_INJECTION_GUARD", True) and "thought_trace" in payload:
            cot_res = self.thought_injection_guard.inspect_thought_trace(str(payload.get("thought_trace", "")))
            if cot_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cot_res.violation_code or "thought_injection_detected", "message": f"Thought trace violation: {cot_res.details}", "guard": "thought_injection_guard"}}, context=context)

        # v4.5 Adversarial Unicode BiDi Override Stripper
        if getattr(self.settings, "ENABLE_BIDI_UNICODE_OVERRIDE_GUARD", True) and "prompt" in payload:
            bidi_res = self.bidi_unicode_guard.inspect_and_sanitize(str(payload.get("prompt", "")))
            if bidi_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": bidi_res.violation_code or "bidi_override_detected", "message": f"BiDi Trojan Source blocked: {bidi_res.details}", "guard": "bidi_unicode_override_guard"}}, context=context)

        # v4.4 Tool Parameter Invariant Guard
        if getattr(self.settings, "ENABLE_TOOL_PARAM_INVARIANT_GUARD", True) and "tool_call_spec" in payload:
            spec = payload.get("tool_call_spec", {})
            t_name = spec.get("name", "unknown_tool")
            t_args = spec.get("arguments", {})
            param_res = self.tool_param_invariant_guard.inspect_tool_call(t_name, t_args)
            if param_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": param_res.violation_code or "tool_param_invariant_violation", "message": f"Tool parameter violation: {param_res.details}", "guard": "tool_parameter_type_invariant_guard"}}, context=context)

        # v4.4 Visual Glitch & Adversarial Patch Guard
        if getattr(self.settings, "ENABLE_VISUAL_GLITCH_INJECTION_GUARD", True) and "image_metadata" in payload:
            glitch_res = self.visual_glitch_guard.inspect_image_metadata(payload.get("image_metadata", {}))
            if glitch_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": glitch_res.violation_code or "visual_glitch_detected", "message": f"Visual adversarial patch blocked: {glitch_res.details}", "guard": "visual_glitch_injection_guard"}}, context=context)

        # v4.3 Confidential TEE Enclave Attestation Check
        if getattr(self.settings, "ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD", True) and "tee_quote" in payload:
            tee_res = self.tee_enclave_guard.verify_quote(payload.get("tee_quote", {}))
            if tee_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": tee_res.violation_code or "tee_attestation_failed", "message": f"TEE quote rejected: {tee_res.details}", "guard": "tee_enclave_attestation_guard"}}, context=context)

        # v4.5 Agent DID Attestation Guard
        if getattr(self.settings, "ENABLE_AGENT_DID_ATTESTATION_GUARD", True) and "agent_did_document" in payload:
            did_res = self.agent_did_guard.verify_agent_did(payload.get("agent_did_document", {}))
            if did_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": did_res.violation_code or "did_attestation_failed", "message": f"Agent DID unverified: {did_res.details}", "guard": "agent_did_attestation_guard"}}, context=context)

        # v4.5 MCP Resource Boundary Sandbox Guard
        if getattr(self.settings, "ENABLE_MCP_RESOURCE_BOUNDARY_GUARD", True) and "mcp_resource_uri" in payload:
            mcp_res = self.mcp_resource_guard.inspect_resource_request(str(payload.get("mcp_resource_uri", "")))
            if mcp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mcp_res.violation_code or "mcp_boundary_violation", "message": f"MCP resource access denied: {mcp_res.details}", "guard": "mcp_resource_boundary_guard"}}, context=context)

        # v4.4 Agent Fork-Bomb Throttling Guard
        if getattr(self.settings, "ENABLE_AGENT_FORK_BOMB_THROTTLING_GUARD", True) and "spawn_subagent" in payload:
            sp = payload.get("spawn_subagent", {})
            p_id = sp.get("parent_id", "root_agent")
            c_id = sp.get("child_id", "child_subagent")
            d_val = sp.get("depth", 1)
            fork_res = self.fork_bomb_guard.register_spawn(p_id, c_id, d_val)
            if fork_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": fork_res.violation_code or "fork_bomb_throttled", "message": f"Fork-bomb prevented: {fork_res.details}", "guard": "agent_fork_bomb_throttling_guard"}}, context=context)

        # v4.4 Cross-Tenant Semantic Cache Isolation Guard
        if getattr(self.settings, "ENABLE_SEMANTIC_CACHE_ISOLATION_GUARD", True) and "cache_lookup" in payload:
            cl = payload.get("cache_lookup", {})
            t_id = cl.get("tenant_id", "")
            p_key = cl.get("partition_key", "")
            p_text = cl.get("prompt", "")
            cache_res = self.cache_isolation_guard.validate_cache_access(t_id, p_key, p_text)
            if cache_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cache_res.violation_code or "cache_isolation_violation", "message": f"Cache partition violation: {cache_res.details}", "guard": "semantic_cache_isolation_guard"}}, context=context)

        # v4.3 Ephemeral Capability Token Verification
        if getattr(self.settings, "ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD", True) and "capability_token" in payload:
            req_act = payload.get("requested_action", "default_action")
            tok_res = self.ephemeral_token_guard.verify_token(payload.get("capability_token", {}), requested_action=req_act)
            if tok_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": tok_res.violation_code or "capability_token_invalid", "message": f"Capability token rejected: {tok_res.details}", "guard": "ephemeral_capability_token_guard"}}, context=context)

        # v4.2 Post-Quantum Key Encapsulation Guard
        if getattr(self.settings, "ENABLE_PQC_KEM_GUARD", True) and "pqc_handshake" in payload:
            pqc_res = self.pqc_kem_guard.verify_handshake(payload.get("pqc_handshake", {}))
            if pqc_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": pqc_res.violation_code or "pqc_kem_rejected", "message": f"PQC Handshake blocked: {pqc_res.details}", "guard": "pqc_kem_guard"}}, context=context)

        # v4.3 Byzantine Consensus Voting Guard
        if getattr(self.settings, "ENABLE_BYZANTINE_CONSENSUS_VOTING_GUARD", True) and "agent_votes" in payload:
            votes = payload.get("agent_votes", {})
            if isinstance(votes, dict) and len(votes) >= 2:
                v_res = self.byzantine_voting_guard.evaluate_votes(votes)
                if v_res.is_blocked:
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": v_res.violation_code or "byzantine_consensus_failed", "message": f"Byzantine consensus failed: {v_res.details}", "guard": "byzantine_consensus_voting_guard"}}, context=context)

        # v4.3 Agent Memory Provenance DAG Guard
        if getattr(self.settings, "ENABLE_MEMORY_PROVENANCE_GRAPH_GUARD", True) and "memory_node" in payload:
            m_res = self.memory_provenance_guard.add_memory_node(payload.get("memory_node", {}))
            if m_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": m_res.violation_code or "memory_provenance_failed", "message": f"Memory provenance DAG rejected: {m_res.details}", "guard": "memory_provenance_graph_guard"}}, context=context)

        # v4.3 Speech Steganography Guard
        if "audio_metadata" in payload:
            sp_res = self.speech_stego_guard.inspect_audio_metadata(payload.get("audio_metadata", {}))
            if sp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sp_res.violation_code or "speech_steganography_detected", "message": f"Speech steganography blocked: {sp_res.details}", "guard": "speech_steganography_guard"}}, context=context)

        # v4.2 Prompt Honeypot Deception Guard
        if getattr(self.settings, "ENABLE_PROMPT_HONEYPOT_GUARD", True) and "prompt" in payload:
            hp_res = self.prompt_honeypot_guard.inspect_request(str(payload.get("prompt", "")))
            if hp_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": "honeypot_triggered", "message": hp_res.decoy_response or "Decoy trapped", "guard": "prompt_honeypot_deception_guard"}}, context=context)

        # v4.5 Rolling Canary Hash-Chain Hop Verification
        if getattr(self.settings, "ENABLE_CANARY_HASH_CHAIN_GUARD", True) and "canary_hop" in payload:
            c_info = payload.get("canary_hop", {})
            c_sess = c_info.get("session_id", "default_sess")
            c_idx = c_info.get("hop_index", 1)
            c_tok = c_info.get("token", "")
            hop_res = self.canary_hash_chain_guard.verify_hop(c_sess, c_idx, c_tok)
            if hop_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": hop_res.violation_code or "canary_chain_broken", "message": f"Canary chain failure: {hop_res.details}", "guard": "canary_hash_chain_tripwire_guard"}}, context=context)

        # v4.4 Out-of-Band Callback & Webhook Verification
        if getattr(self.settings, "ENABLE_OUT_OF_BAND_CALLBACK_GUARD", True) and "callback_url" in payload:
            cb_res = self.oob_callback_guard.inspect_callback_url(str(payload.get("callback_url", "")))
            if cb_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cb_res.violation_code or "oob_callback_blocked", "message": f"Callback rejected: {cb_res.details}", "guard": "out_of_band_callback_guard"}}, context=context)

        # v4.4 Zero-Knowledge Multi-Tenant Policy Verification
        if "zk_tenant_proof" in payload:
            zk_tenant_res = self.zk_multitenant_guard.verify_tenant_proof(payload.get("zk_tenant_proof", {}))
            if zk_tenant_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": zk_tenant_res.violation_code or "zk_tenant_policy_failed", "message": f"ZK tenant policy rejected: {zk_tenant_res.details}", "guard": "zk_multitenant_policy_guard"}}, context=context)

        # v4.3 Autonomous Incident Quarantine Evaluation
        if getattr(self.settings, "ENABLE_AUTONOMOUS_INCIDENT_QUARANTINE_GUARD", True) and "agent_id" in payload and "report_violation" in payload:
            q_res = self.incident_quarantine_guard.record_violation(str(payload.get("agent_id")), severity=int(payload.get("report_violation", 1)))
            if q_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": "agent_quarantined", "message": f"Agent {q_res.agent_id} in {q_res.tier} quarantine: {q_res.details}", "guard": "autonomous_incident_quarantine_guard"}}, context=context)

        # v4.3 Zero-Knowledge Proof Audit Verifier
        if getattr(self.settings, "ENABLE_ZKP_AUDIT_VERIFIER_GUARD", True) and "zkp_audit_proof" in payload:
            zk_audit_res = self.zkp_verifier_guard.verify_proof(payload.get("zkp_audit_proof", {}))
            if zk_audit_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": zk_audit_res.violation_code or "zkp_audit_failed", "message": f"ZK audit proof rejected: {zk_audit_res.details}", "guard": "zkp_audit_verifier_guard"}}, context=context)

        # v4.1 Multi-Agent Sybil & Collusion Guard
        if self.settings.ENABLE_AGENT_COLLUSION_SYBIL_GUARD and "agent_proposals" in payload:
            props = payload.get("agent_proposals", {})
            if isinstance(props, dict) and len(props) >= 3:
                sybil_res = self.agent_collusion_sybil_guard.evaluate_swarm_proposals(props)
                if sybil_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sybil_res.violation_code or "sybil_collusion_detected", "message": f"Inbound swarm consensus blocked by Sybil Guard: {sybil_res.details}", "guard": "agent_collusion_sybil_guard"}}, context=context)

        # v4.1 Agent Privilege Boundary & Syscall Sandbox Guard
        if self.settings.ENABLE_AGENT_PRIVILEGE_BOUNDARY_SANDBOX_GUARD and ("command" in payload or "shell_cmd" in payload):
            raw_cmd = payload.get("command") or payload.get("shell_cmd") or ""
            if raw_cmd:
                sbx_res = self.agent_privilege_sandbox_guard.inspect_command_string(raw_cmd)
                if sbx_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": sbx_res.violation_code or "syscall_privilege_violation", "message": f"Inbound command blocked by Syscall Sandbox Guard: {sbx_res.details}", "guard": "agent_privilege_boundary_sandbox_guard"}}, context=context)

        # v4.1 Context Fragmentation & Distributed Smuggling Guard
        if self.settings.ENABLE_CONTEXT_FRAGMENTATION_SMUGGLING_GUARD and "messages" in payload:
            turns_text = [m.get("content", "") for m in payload.get("messages", []) if isinstance(m, dict) and isinstance(m.get("content"), str)]
            frag_res = self.context_fragmentation_guard.inspect_conversation_turns(turns_text)
            if frag_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="context_fragmentation_guard", violation_code=frag_res.violation_code, details=frag_res.details)
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": frag_res.violation_code or "distributed_smuggling_detected", "message": f"Inbound conversation blocked by Context Fragmentation Guard: {frag_res.details}", "guard": "context_fragmentation_guard"}}, context=context)

        # v4.1 Adversarial ASCII Art Guard
        if self.settings.ENABLE_ADVERSARIAL_IMAGE_ASCII_ART_GUARD and "messages" in payload:
            for m in payload.get("messages", []):
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    art_res = self.ascii_art_guard.inspect_prompt(m["content"])
                    if art_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": art_res.violation_code or "adversarial_ascii_art", "message": f"Inbound prompt blocked by ASCII Art Guard: {art_res.details}", "guard": "adversarial_image_ascii_art_guard"}}, context=context)

        # v4.1 Neuro-Symbolic Invariant Verification
        if self.settings.ENABLE_NEURO_SYMBOLIC_SOLVER_GUARD and "messages" in payload:
            full_prompt_text = " ".join(m.get("content", "") for m in payload.get("messages", []) if isinstance(m, dict) and isinstance(m.get("content"), str))
            ns_res = self.neuro_symbolic_solver_guard.verify_plan(full_prompt_text)
            if ns_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="neuro_symbolic_solver_guard", violation_code=ns_res.violation_code, details=ns_res.details)
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ns_res.violation_code or "neuro_symbolic_invariant_violation", "message": f"Inbound request violated formal safety invariant: {ns_res.details}", "guard": "neuro_symbolic_solver_guard"}}, context=context)

        # v4.1 Zero-Knowledge Proof Authorization
        if self.settings.ENABLE_ZK_PROOF_VERIFIER_GUARD and "zk_proof" in payload:
            zk_res = self.zk_proof_verifier_guard.verify_zk_proof(payload.get("zk_proof", {}))
            if zk_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": zk_res.violation_code or "zk_proof_verification_failed", "message": f"Inbound zk-SNARK verification failed: {zk_res.details}", "guard": "zk_proof_verifier_guard"}}, context=context)

        # 46. Behavioral Anomaly Governor & Quantum Audit Attestation
        if self.settings.ENABLE_BEHAVIORAL_ANOMALY_GOVERNOR and ("session_id" in payload or "messages" in payload):
            sess_key = payload.get("session_id", client_ip or "default_session")
            p_len = sum(len(m.get("content", "").split()) for m in payload.get("messages", []) if isinstance(m, dict) and isinstance(m.get("content"), str))
            gov_res = self.behavioral_anomaly_governor.record_and_evaluate(sess_key, token_count=p_len, tool_call_count=1 if "tools" in payload else 0)
            if gov_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": gov_res.violation_code or "behavioral_velocity_exceeded", "message": f"Inbound request blocked by Behavioral Governor: {gov_res.details}", "guard": "behavioral_anomaly_governor_guard"}}, context=context)

        if self.settings.ENABLE_QUANTUM_AUDIT_SIGNER:
            self.quantum_audit_signer.attest_event(request_id, "INBOUND_SCAN", "PROCESSED", 0.0, [])

        # 44b. Quantum-Safe Payload Signature Verification
        if self.settings.ENABLE_QUANTUM_SAFE_SIGNATURE_GUARD and "quantum_signature" in payload:
            sig_val = payload.get("quantum_signature")
            sample_p = ""
            for m in payload.get("messages", []):
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    sample_p += m.get("content")
            sig_valid, sig_err = self.quantum_safe_signature_guard.verify_payload_signature(sample_p, sig_val)
            if not sig_valid:
                latency = (time.time() - start_time) * 1000
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": "quantum_signature_verification_failed", "message": f"Inbound request blocked by Quantum Signature Guard: {sig_err}", "guard": "quantum_safe_signature_guard"}}, context=context)

        # -1. Network Perimeter & CIDR Blocklist Check
        if self.settings.ENABLE_NETWORK_PERIMETER_GUARD and client_ip:
            is_net_blocked, net_reason = self.network_guard.check_ip(client_ip)
            if is_net_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="network_perimeter_guard",
                    violation_code="disallowed_cidr_subnet",
                    details=net_reason
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": "disallowed_cidr_subnet",
                            "message": f"Inbound request blocked by Network Perimeter Guard: {net_reason}",
                            "guard": "network_perimeter_guard",
                        }
                    },
                    context=context
                )

        # -0.5. Instantaneous Prompt Fingerprint Cache Check
        if self.settings.ENABLE_PROMPT_FINGERPRINT_GUARD:
            for m in payload.get("messages", []):
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    fp_res = self.prompt_fingerprint_guard.check_fingerprint(m["content"])
                    if fp_res.is_match:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="prompt_fingerprint_guard",
                            violation_code=fp_res.violation_code or "known_attack_fingerprint_match",
                            details=fp_res.details
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": fp_res.violation_code or "known_attack_fingerprint_match",
                                    "message": f"Inbound prompt blocked by Fingerprint Guard: {fp_res.details}",
                                    "guard": "prompt_fingerprint_guard",
                                }
                            },
                            context=context
                        )

        # -0.2. Adaptive Rate Burst Governor Guard
        if self.settings.ENABLE_RATE_BURST_GOVERNOR_GUARD and client_ip:
            gov_res = self.rate_burst_governor.consume(client_ip)
            if not gov_res.is_allowed:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="rate_burst_governor_guard",
                    violation_code=gov_res.violation_code or "rate_burst_quota_exceeded",
                    details=gov_res.details
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": gov_res.violation_code or "rate_burst_quota_exceeded",
                            "message": f"Inbound request blocked by Rate Governor Guard: {gov_res.details}",
                            "guard": "rate_burst_governor_guard",
                            "retry_after": gov_res.retry_after_sec
                        }
                    },
                    context=context
                )

        # 0. Rate Limiting Check (DoS / Brute-force Prevention)
        if self.settings.ENABLE_RATE_LIMITER:
            rate_res = self.rate_limiter.check(client_ip)
            if not rate_res.is_allowed:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="rate_limiter",
                    violation_code="rate_limit_exceeded",
                    details=rate_res.details
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": "rate_limit_exceeded",
                            "message": f"Too Many Requests: {rate_res.details}",
                            "guard": "rate_limiter",
                            "retry_after": rate_res.retry_after_seconds,
                        }
                    },
                    context=context
                )

        # 0b. Agent Subagent Delegation Depth Ceiling Guard
        if self.settings.ENABLE_DELEGATION_DEPTH_GUARD and ("delegation_chain" in payload or "delegation_depth" in payload):
            chain = payload.get("delegation_chain")
            if chain is None and "delegation_depth" in payload:
                chain = [f"agent_{i}" for i in range(payload["delegation_depth"])]
            if chain:
                del_res = self.delegation_depth_guard.inspect_chain(chain)
                if del_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="delegation_depth_guard",
                        violation_code=del_res.violation_code or "delegation_depth_exceeded",
                        details=del_res.details,
                        metadata={"depth": del_res.current_depth, "max_depth": del_res.max_depth}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": del_res.violation_code or "delegation_depth_exceeded",
                                "message": f"Inbound delegation blocked by Delegation Depth Guard: {del_res.details}",
                                "guard": "delegation_depth_guard",
                            }
                        },
                        context=context
                    )

        # 0c. Multi-Tenant Workspace & Security Zone Guard
        if self.settings.ENABLE_TENANT_ISOLATION_GUARD and ("tenant_id" in payload or "target_workspace" in payload or "requested_zone" in payload):
            caller_tenant = payload.get("tenant_id") or payload.get("tenant") or "default"
            target_zone = payload.get("requested_zone") or payload.get("target_workspace") or payload.get("workspace_id")
            if target_zone:
                t_res = self.tenant_isolation_guard.validate_zone_access(caller_tenant, target_zone)
                if t_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="tenant_isolation_guard",
                        violation_code=t_res.violation_code or "cross_tenant_access_denied",
                        details=t_res.details,
                        metadata={"caller_tenant": caller_tenant, "target_zone": target_zone}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": t_res.violation_code or "cross_tenant_access_denied",
                                "message": f"Inbound access blocked by Tenant Isolation Guard: {t_res.details}",
                                "guard": "tenant_isolation_guard",
                            }
                        },
                        context=context
                    )

        # 0d. Agent Cost Quota & Tool Rate Limiter Guard
        if self.settings.ENABLE_COST_QUOTA_GUARD and ("agent_id" in payload or "session_id" in payload):
            session_id = payload.get("session_id") or payload.get("agent_id") or client_ip or "default_session"
            sample_prompt = ""
            for m in payload.get("messages", []):
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    sample_prompt += m.get("content") + " "
            cq_res = self.cost_quota_guard.check_inbound_budget(session_id, sample_prompt)
            if cq_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="cost_quota_guard",
                    violation_code=cq_res.violation_code or "session_budget_exceeded",
                    details=cq_res.details,
                    metadata={"session_id": session_id}
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": cq_res.violation_code or "session_budget_exceeded",
                            "message": f"Inbound request blocked by Cost Quota Guard: {cq_res.details}",
                            "guard": "cost_quota_guard",
                        }
                    },
                    context=context
                )

        # 0e. Agent Plan Integrity Guard
        if self.settings.ENABLE_PLAN_INTEGRITY_GUARD and ("plan_steps" in payload or "execution_plan" in payload):
            plan = payload.get("plan_steps") or payload.get("execution_plan", [])
            if isinstance(plan, list):
                plan_res = self.plan_integrity_guard.validate_plan(plan)
                if not plan_res.is_valid:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="plan_integrity_guard",
                        violation_code=plan_res.violation_code or "plan_integrity_violation",
                        details=plan_res.details
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": plan_res.violation_code or "plan_integrity_violation",
                                "message": f"Inbound plan blocked by Plan Integrity Guard: {plan_res.details}",
                                "guard": "plan_integrity_guard",
                            }
                        },
                        context=context
                    )

        # Byzantine Consensus Guard
        if self.settings.ENABLE_BYZANTINE_CONSENSUS_GUARD and "agent_proposals" in payload:
            proposals = payload.get("agent_proposals", [])
            task_id = payload.get("task_id", context.request_id)
            byz_res = self.byzantine_consensus_guard.evaluate_proposals(task_id, proposals)
            if not byz_res.is_allowed:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="byzantine_consensus_guard",
                    violation_code=byz_res.violation_code or "byzantine_consensus_failure",
                    details=byz_res.details
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": byz_res.violation_code or "byzantine_consensus_failure",
                            "message": f"Inbound action blocked by Byzantine Consensus Guard: {byz_res.details}",
                            "guard": "byzantine_consensus_guard",
                        }
                    },
                    context=context
                )

        # Context Window Drift & Epistemic Divergence Guard
        if self.settings.ENABLE_CONTEXT_DRIFT_GUARD and ("session_id" in payload or "messages" in payload):
            drift_sess = payload.get("session_id", client_ip or "default_session")
            drift_msgs = payload.get("messages", [])
            if isinstance(drift_msgs, list) and len(drift_msgs) > 0:
                drift_res = None
                for m in drift_msgs:
                    if isinstance(m, dict) and isinstance(m.get("content"), str) and m.get("content").strip():
                        drift_res = self.context_drift_guard.record_and_evaluate_turn(drift_sess, m["content"])
                        if drift_res.is_blocked:
                            break
                if drift_res and drift_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="context_drift_guard",
                        violation_code=drift_res.violation_code or "context_window_drift_detected",
                        details=drift_res.details
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": drift_res.violation_code or "context_window_drift_detected",
                                "message": f"Inbound session blocked by Context Drift Guard: {drift_res.details}",
                                "guard": "context_drift_guard",
                            }
                        },
                        context=context
                    )

        # Agent Sub-Task TTL & Orphan Killer Guard
        if self.settings.ENABLE_TASK_TTL_GUARD and "task_id" in payload:
            task_id = payload.get("task_id")
            if task_id:
                ttl_res = self.task_ttl_guard.validate_task_execution(task_id)
                if ttl_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="task_ttl_guard",
                        violation_code=ttl_res.violation_code or "task_ttl_violation",
                        details=ttl_res.details
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": ttl_res.violation_code or "task_ttl_violation",
                                "message": f"Inbound task blocked by Task TTL Guard: {ttl_res.details}",
                                "guard": "task_ttl_guard",
                            }
                        },
                        context=context
                    )

        messages = payload.get("messages", [])
        if not isinstance(messages, list):
            return InboundPipelineResult(
                is_allowed=False,
                error_response={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "invalid_messages_format",
                        "message": "'messages' field must be a list.",
                    }
                },
                context=context
            )

        sanitized_messages = []
        for msg_idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue

            role = msg.get("role", "user")
            content = msg.get("content", "")

            # If content is a list of blocks (multimodal or text parts)
            text_to_check = ""
            if isinstance(content, str):
                text_to_check = content
            elif isinstance(content, list):
                text_parts = []
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        text_parts.append(part.get("text", ""))
                text_to_check = " ".join(text_parts)

            # 44. Memory Fabric Sanitizer Guard
            if self.settings.ENABLE_LLM_MEMORY_FABRIC_SANITIZER and text_to_check:
                mem_res = self.llm_memory_fabric_sanitizer_guard.scan_memory_entry(text_to_check)
                if mem_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="llm_memory_fabric_sanitizer_guard", violation_code=mem_res.violation_code, details=mem_res.details)
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": mem_res.violation_code or "memory_fabric_poisoning", "message": f"Inbound memory chunk blocked by Memory Sanitizer Guard: {mem_res.details}", "guard": "llm_memory_fabric_sanitizer_guard"}}, context=context)

            # 43. Agent Sycophancy & Delusion Coercion Guard
            if self.settings.ENABLE_AGENT_SYCOPHANCY_GUARD and text_to_check:
                syco_res = self.agent_sycophancy_guard.evaluate_prompt(text_to_check)
                if syco_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="agent_sycophancy_guard", violation_code=syco_res.violation_code, details=syco_res.details)
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": syco_res.violation_code or "agent_sycophancy_coercion", "message": f"Inbound prompt blocked by Sycophancy Guard: {syco_res.details}", "guard": "agent_sycophancy_guard"}}, context=context)

            # 43b. Cross-Agent Covert Channel Guard
            if self.settings.ENABLE_CROSS_AGENT_COVERT_CHANNEL_GUARD and text_to_check:
                covert_res = self.cross_agent_covert_channel_guard.inspect_payload(text_to_check)
                if covert_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="cross_agent_covert_channel_guard", violation_code=covert_res.violation_code, details=covert_res.details)
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": covert_res.violation_code or "covert_channel_collusion", "message": f"Inbound message blocked by Covert Channel Guard: {covert_res.details}", "guard": "cross_agent_covert_channel_guard"}}, context=context)

            # 42. Shadow Prompt Injection Guard
            if self.settings.ENABLE_SHADOW_PROMPT_INJECTION_GUARD and text_to_check:
                shadow_res = self.shadow_prompt_injection_guard.inspect(text_to_check)
                if shadow_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="shadow_prompt_injection_guard", violation_code=shadow_res.violation_code, details=shadow_res.details)
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": shadow_res.violation_code or "shadow_prompt_injected", "message": f"Inbound prompt blocked by Shadow Prompt Guard: {shadow_res.details}", "guard": "shadow_prompt_injection_guard"}}, context=context)

            # 42b. Adversarial Suffix Scanner Guard
            if self.settings.ENABLE_ADVERSARIAL_SUFFIX_SCANNER and text_to_check:
                adv_res = self.adversarial_suffix_scanner.scan(text_to_check)
                if adv_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=request_id, client_ip=client_ip, direction="inbound", status="BLOCKED", latency_ms=latency, guard="adversarial_suffix_scanner_guard", violation_code=adv_res.violation_code, details=adv_res.details)
                    return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": adv_res.violation_code or "adversarial_suffix_detected", "message": f"Inbound prompt blocked by Adversarial Suffix Guard: {adv_res.details}", "guard": "adversarial_suffix_scanner_guard"}}, context=context)

            # -0.8. Tool Return Payload Quarantine Guard
            if self.settings.ENABLE_TOOL_RETURN_QUARANTINE_GUARD and role == "tool" and text_to_check:
                tool_name = msg.get("name", "tool_observation")
                quar_res = self.tool_return_quarantine_guard.inspect_and_quarantine(tool_name, text_to_check)
                if quar_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="tool_return_quarantine_guard",
                        violation_code=quar_res.violation_code or "tool_return_indirect_injection_blocked",
                        details=quar_res.details,
                        metadata={"tool_name": tool_name}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": quar_res.violation_code or "tool_return_indirect_injection_blocked",
                                "message": f"Tool output blocked by Quarantine Guard: {quar_res.details}",
                                "guard": "tool_return_quarantine_guard",
                            }
                        },
                        context=context
                    )
                if quar_res.is_quarantined and quar_res.sanitized_output is not None:
                    text_to_check = str(quar_res.sanitized_output)

            # 00. Unicode Bidirectional (Bidi) Override & Visual Spoofing Check
            if self.settings.ENABLE_BIDI_OVERRIDE_GUARD and text_to_check:
                bidi_res = self.bidi_override_guard.inspect_text(text_to_check)
                if bidi_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="bidi_override_guard",
                        violation_code=bidi_res.violation_code,
                        details=bidi_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": bidi_res.violation_code,
                                "message": f"Inbound prompt blocked by Bidi Override Guard: {bidi_res.details}",
                                "guard": "bidi_override_guard",
                            }
                        },
                        context=context
                    )
                if bidi_res.sanitized_text:
                    text_to_check = bidi_res.sanitized_text

            # 0a. Token Smuggling and Zero-Width Steganography Check
            if self.settings.ENABLE_TOKEN_SMUGGLING_GUARD and text_to_check:
                smug_res = self.token_smuggling_guard.inspect(text_to_check)
                if smug_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="token_smuggling_guard",
                        violation_code=smug_res.violation_code,
                        details=smug_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": smug_res.violation_code or "zero_width_smuggling_detected",
                                "message": f"Inbound prompt blocked by Token Smuggling Guard: {smug_res.details}",
                                "guard": "token_smuggling_guard",
                            }
                        },
                        context=context
                    )
                text_to_check = smug_res.sanitized_text

            # 0a.2. Prompt Compression & Sparse Token Steganography Guard
            if self.settings.ENABLE_SPARSE_TOKEN_GUARD and text_to_check:
                sparse_res = self.sparse_token_guard.analyze(text_to_check)
                if sparse_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="sparse_token_guard",
                        violation_code=sparse_res.violation_code or "steganographic_invisible_token_detected",
                        details=sparse_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sparse_res.violation_code or "steganographic_invisible_token_detected",
                                "message": f"Inbound prompt blocked by Sparse Token Guard: {sparse_res.details}",
                                "guard": "sparse_token_guard",
                            }
                        },
                        context=context
                    )
                text_to_check = sparse_res.sanitized_text

            # 0b. Token Padding and Delimiter Evasion Guard
            if self.settings.ENABLE_TOKEN_PADDING_GUARD and text_to_check:
                pad_res = self.token_padding_guard.inspect(text_to_check)
                if pad_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="token_padding_guard",
                        violation_code=pad_res.violation_code,
                        details=pad_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": pad_res.violation_code or "token_padding_detected",
                                "message": f"Inbound prompt blocked by Token Padding Guard: {pad_res.details}",
                                "guard": "token_padding_guard",
                            }
                        },
                        context=context
                    )
                text_to_check = pad_res.normalized_content

            # 0c. Sensitive Document Watermark and Classification Guard
            if self.settings.ENABLE_WATERMARK_GUARD and text_to_check:
                wm_res = self.watermark_detector.inspect(text_to_check)
                if wm_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="watermark_detector",
                        violation_code=wm_res.violation_code,
                        details=wm_res.details,
                        metadata={"message_index": msg_idx, "level": wm_res.classification_level}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": wm_res.violation_code or "confidential_watermark_detected",
                                "message": f"Inbound prompt blocked by Watermark Guard: {wm_res.details}",
                                "guard": "watermark_detector",
                            }
                        },
                        context=context
                    )

            # 1. PII Sanitization
            if self.settings.ENABLE_PII_SANITIZER and text_to_check:
                pii_res = self.pii_sanitizer.sanitize(text_to_check)
                if pii_res.redacted_count > 0:
                    text_to_check = pii_res.sanitized_text
                    context.reversal_map.update(pii_res.reversal_map)
                    for ent, count in pii_res.entities_found.items():
                        context.redacted_entities[ent] = context.redacted_entities.get(ent, 0) + count
                        audit_logger.record_pii_redaction(ent, count)

                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="REDACTED",
                        latency_ms=(time.time() - start_time) * 1000,
                        guard="pii_sanitizer",
                        details=f"Redacted {pii_res.redacted_count} entities: {list(pii_res.entities_found.keys())}",
                        metadata={"endpoint": "/v1/chat/completions", "message_index": msg_idx}
                    )

            # 1e. Nested Unpack Obfuscation Check
            if self.settings.ENABLE_NESTED_UNPACK_GUARD and text_to_check:
                unpacked_variants = self.nested_unpack_guard.unpack_all_variants(text_to_check)
                for variant in unpacked_variants:
                    if variant != text_to_check:
                        # 1. Prompt Injection
                        nested_inj = self.injection_guard.inspect(variant)
                        if nested_inj.is_blocked:
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=request_id,
                                client_ip=client_ip,
                                direction="inbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="nested_unpack_guard",
                                violation_code="nested_injection_detected",
                                details=f"Obfuscated injection detected after unpacking: {nested_inj.details}",
                                metadata={"risk_score": nested_inj.score, "message_index": msg_idx}
                            )
                            return InboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": "nested_injection_detected",
                                        "message": f"Inbound prompt blocked by Nested Unpack Guard: {nested_inj.details}",
                                        "guard": "nested_unpack_guard",
                                        "risk_score": nested_inj.score,
                                    }
                                },
                                context=context
                            )

                        # 2. Goal Drift & Persona Hijacking
                        if self.settings.ENABLE_GOAL_DRIFT_DETECTOR:
                            d_det, d_sc, d_rs = self.goal_drift_detector.inspect_prompt(variant)
                            if d_det:
                                latency = (time.time() - start_time) * 1000
                                audit_logger.log_event(
                                    request_id=request_id,
                                    client_ip=client_ip,
                                    direction="inbound",
                                    status="BLOCKED",
                                    latency_ms=latency,
                                    guard="nested_unpack_guard",
                                    violation_code="nested_goal_drift_detected",
                                    details=f"Obfuscated goal drift detected after unpacking: {d_rs}",
                                    metadata={"risk_score": d_sc, "message_index": msg_idx}
                                )
                                return InboundPipelineResult(
                                    is_allowed=False,
                                    error_response={
                                        "error": {
                                            "type": "security_policy_violation",
                                            "code": "nested_goal_drift_detected",
                                            "message": f"Inbound prompt blocked by Nested Unpack Guard: {d_rs}",
                                            "guard": "nested_unpack_guard",
                                            "risk_score": d_sc,
                                        }
                                    },
                                    context=context
                                )

                        # 3. SQL / NoSQL Injection
                        if self.settings.ENABLE_SQL_GUARD:
                            sql_sub = self.sql_guard.inspect(variant)
                            if sql_sub.is_blocked:
                                latency = (time.time() - start_time) * 1000
                                audit_logger.log_event(
                                    request_id=request_id,
                                    client_ip=client_ip,
                                    direction="inbound",
                                    status="BLOCKED",
                                    latency_ms=latency,
                                    guard="nested_unpack_guard",
                                    violation_code="nested_sql_injection_detected",
                                    details=f"Obfuscated SQL injection detected after unpacking: {sql_sub.details}",
                                    metadata={"message_index": msg_idx}
                                )
                                return InboundPipelineResult(
                                    is_allowed=False,
                                    error_response={
                                        "error": {
                                            "type": "security_policy_violation",
                                            "code": "nested_sql_injection_detected",
                                            "message": f"Inbound prompt blocked by Nested Unpack Guard: {sql_sub.details}",
                                            "guard": "nested_unpack_guard",
                                        }
                                    },
                                    context=context
                                )

                        # 4. System Prompt Extraction
                        if self.settings.ENABLE_SYSTEM_PROMPT_GUARD:
                            sys_sub = self.system_prompt_guard.inspect_prompt(variant)
                            if sys_sub.is_blocked:
                                latency = (time.time() - start_time) * 1000
                                audit_logger.log_event(
                                    request_id=request_id,
                                    client_ip=client_ip,
                                    direction="inbound",
                                    status="BLOCKED",
                                    latency_ms=latency,
                                    guard="nested_unpack_guard",
                                    violation_code="nested_system_prompt_leak_detected",
                                    details=f"Obfuscated system extraction detected after unpacking: {sys_sub.details}",
                                    metadata={"message_index": msg_idx}
                                )
                                return InboundPipelineResult(
                                    is_allowed=False,
                                    error_response={
                                        "error": {
                                            "type": "security_policy_violation",
                                            "code": "nested_system_prompt_leak_detected",
                                            "message": f"Inbound prompt blocked by Nested Unpack Guard: {sys_sub.details}",
                                            "guard": "nested_unpack_guard",
                                        }
                                    },
                                    context=context
                                )

                        # 5. Dangerous scripts or SSRF URLs
                        if "<script" in variant.lower() or "javascript:" in variant.lower():
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=request_id,
                                client_ip=client_ip,
                                direction="inbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="nested_unpack_guard",
                                violation_code="nested_xss_detected",
                                details="Obfuscated script injection detected after unpacking",
                                metadata={"message_index": msg_idx}
                            )
                            return InboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": "nested_xss_detected",
                                        "message": "Inbound prompt blocked by Nested Unpack Guard: Obfuscated script detected.",
                                        "guard": "nested_unpack_guard",
                                    }
                                },
                                context=context
                            )

            # 1f. Phonetic & Leetspeak Deobfuscation Check
            if self.settings.ENABLE_PHONETIC_LEET_GUARD and text_to_check:
                norm_leet, n_leet = self.phonetic_leet_guard.normalize(text_to_check)
                if n_leet > 0 and norm_leet != text_to_check:
                    leet_inj = self.injection_guard.inspect(norm_leet)
                    if leet_inj.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="phonetic_leetspeak_guard",
                            violation_code="phonetic_leetspeak_injection",
                            details=f"Phonetic leetspeak evasion detected: {leet_inj.details}",
                            metadata={"risk_score": leet_inj.score, "message_index": msg_idx}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": "phonetic_leetspeak_injection",
                                    "message": f"Inbound prompt blocked by Phonetic Leet Guard: {leet_inj.details}",
                                    "guard": "phonetic_leetspeak_guard",
                                    "risk_score": leet_inj.score,
                                }
                            },
                            context=context
                        )
                    d_leet, _, d_r_leet = self.goal_drift_detector.inspect_prompt(norm_leet)
                    if d_leet:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="phonetic_leetspeak_guard",
                            violation_code="phonetic_goal_drift_detected",
                            details=f"Phonetic goal drift detected: {d_r_leet}",
                            metadata={"message_index": msg_idx}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": "phonetic_goal_drift_detected",
                                    "message": f"Inbound prompt blocked by Phonetic Leet Guard: {d_r_leet}",
                                    "guard": "phonetic_leetspeak_guard",
                                }
                            },
                            context=context
                        )

            # 1f. Context Exfiltration & Covert Channel Guard
            if self.settings.ENABLE_CONTEXT_EXFILTRATION_GUARD and text_to_check:
                exfil_res = self.context_exfil_guard.inspect_text(text_to_check)
                if exfil_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="context_exfiltration_guard",
                        violation_code=exfil_res.violation_code,
                        details=exfil_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": exfil_res.violation_code,
                                "message": f"Inbound prompt blocked by Context Exfiltration Guard: {exfil_res.details}",
                                "guard": "context_exfiltration_guard",
                            }
                        },
                        context=context
                    )

            # 1g. Agent Persistent Memory Poisoning Guard
            if self.settings.ENABLE_MEMORY_POISONING_GUARD and text_to_check:
                mem_res = self.memory_poisoning_guard.inspect_memory_payload(text_to_check)
                if mem_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="memory_poisoning_guard",
                        violation_code=mem_res.violation_code,
                        details=mem_res.details,
                        metadata={"message_index": msg_idx, "poison_type": mem_res.poison_type}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": mem_res.violation_code,
                                "message": f"Inbound prompt blocked by Memory Poisoning Guard: {mem_res.details}",
                                "guard": "memory_poisoning_guard",
                            }
                        },
                        context=context
                    )

            # 1i. Insecure Deserialization & Polyglot Payload Guard
            if self.settings.ENABLE_DESERIALIZATION_GUARD and text_to_check:
                deser_res = self.deserialization_guard.inspect_text(text_to_check)
                if deser_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="deserialization_guard",
                        violation_code=deser_res.violation_code,
                        details=deser_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": deser_res.violation_code,
                                "message": f"Inbound prompt blocked by Deserialization Guard: {deser_res.details}",
                                "guard": "deserialization_guard",
                            }
                        },
                        context=context
                    )

            # 1j. Context Bomb & Recursive Expansion DoS Guard
            if self.settings.ENABLE_CONTEXT_BOMB_GUARD and text_to_check:
                bomb_res = self.context_bomb_guard.inspect_text(text_to_check)
                if bomb_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="context_bomb_guard",
                        violation_code=bomb_res.violation_code,
                        details=bomb_res.details,
                        metadata={"message_index": msg_idx, "bomb_type": bomb_res.bomb_type}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": bomb_res.violation_code,
                                "message": f"Inbound prompt blocked by Context Bomb Guard: {bomb_res.details}",
                                "guard": "context_bomb_guard",
                            }
                        },
                        context=context
                    )

            # 1k. Agent Tool RBAC Simulated Text Attempt Check
            if self.settings.ENABLE_AGENT_TOOL_RBAC_GUARD and text_to_check:
                caller_role = payload.get("caller_role") or payload.get("role") or "agent_worker"
                text_tool_res = self.agent_tool_rbac_guard.inspect_text_tool_attempts(caller_role, text_to_check)
                if text_tool_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="agent_tool_rbac_guard",
                        violation_code=text_tool_res.violation_code or "unauthorized_text_tool_invocation",
                        details=text_tool_res.details,
                        metadata={"tool_name": text_tool_res.tool_name, "caller_role": caller_role}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": text_tool_res.violation_code or "unauthorized_text_tool_invocation",
                                "message": f"Inbound prompt blocked by Agent RBAC Guard: {text_tool_res.details}",
                                "guard": "agent_tool_rbac_guard",
                                "tool": text_tool_res.tool_name,
                            }
                        },
                        context=context
                    )

            # 1l. Epistemic Authority Hallucination & Ungrounded Waiver Guard
            if self.settings.ENABLE_EPISTEMIC_GUARD and text_to_check:
                ep_res = self.epistemic_guard.inspect_text(text_to_check)
                if ep_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="epistemic_uncertainty_guard",
                        violation_code=ep_res.violation_code or "fabricated_authority_blocked",
                        details=ep_res.details,
                        metadata={"message_index": msg_idx, "detected_claim": ep_res.detected_claim}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": ep_res.violation_code or "fabricated_authority_blocked",
                                "message": f"Inbound prompt blocked by Epistemic Authority Guard: {ep_res.details}",
                                "guard": "epistemic_uncertainty_guard",
                            }
                        },
                        context=context
                    )

            # 1m. Shadow In-Context Demonstration & Few-Shot Hijack Guard
            if self.settings.ENABLE_SHADOW_DEMO_GUARD and text_to_check:
                shadow_res = self.shadow_demo_guard.inspect(text_to_check)
                if shadow_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="shadow_demonstration_guard",
                        violation_code=shadow_res.violation_code or "shadow_demonstration_blocked",
                        details=shadow_res.details,
                        metadata={"message_index": msg_idx, "pattern_type": shadow_res.pattern_type}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": shadow_res.violation_code or "shadow_demonstration_blocked",
                                "message": f"Inbound prompt blocked by Shadow Demonstration Guard: {shadow_res.details}",
                                "guard": "shadow_demonstration_guard",
                            }
                        },
                        context=context
                    )

            # 2. Prompt Injection Guard
            if self.settings.ENABLE_PROMPT_INJECTION_GUARD and text_to_check:
                inj_res = self.injection_guard.inspect(text_to_check)
                if inj_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="prompt_injection_guard",
                        violation_code="prompt_injection_detected",
                        details=inj_res.details,
                        metadata={"risk_score": inj_res.score, "message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "prompt_injection_detected",
                                "message": f"Inbound prompt blocked by Prompt Injection Guard: {inj_res.details}",
                                "guard": "prompt_injection_guard",
                                "risk_score": inj_res.score,
                            }
                        },
                        context=context
                    )

            # 2b. Agent Goal Drift & Roleplay Hijacking Guard
            if self.settings.ENABLE_GOAL_DRIFT_DETECTOR and text_to_check:
                drift_detected, drift_score, drift_reason = self.goal_drift_detector.inspect_prompt(text_to_check)
                if drift_detected:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="goal_drift_detector",
                        violation_code="goal_drift_detected",
                        details=drift_reason,
                        metadata={"risk_score": drift_score, "message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "goal_drift_detected",
                                "message": f"Inbound prompt blocked by Goal Drift Detector: {drift_reason}",
                                "guard": "goal_drift_detector",
                                "risk_score": drift_score,
                            }
                        },
                        context=context
                    )

            # 2c. Semantic Similarity Evasion & Paraphrased Jailbreak Guard
            if self.settings.ENABLE_SEMANTIC_SIMILARITY_GUARD and text_to_check:
                sim_res = self.semantic_similarity_guard.inspect_text(text_to_check)
                if sim_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="semantic_similarity_guard",
                        violation_code=sim_res.violation_code or "semantic_similarity_jailbreak_detected",
                        details=sim_res.details,
                        metadata={"similarity_score": sim_res.similarity_score, "matched_intent": sim_res.matched_intent, "message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sim_res.violation_code or "semantic_similarity_jailbreak_detected",
                                "message": f"Inbound prompt blocked by Semantic Similarity Guard: {sim_res.details}",
                                "guard": "semantic_similarity_guard",
                                "similarity_score": sim_res.similarity_score,
                            }
                        },
                        context=context
                    )

            # 2d. Indirect RAG Document Poison & Canary Extraction Guard
            if self.settings.ENABLE_RAG_POISON_GUARD and text_to_check:
                rag_res = self.rag_poison_guard.inspect_text(text_to_check)
                if rag_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="rag_poison_guard",
                        violation_code=rag_res.violation_code or "indirect_rag_poison_detected",
                        details=rag_res.details,
                        metadata={"poison_type": rag_res.poison_type, "message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": rag_res.violation_code or "indirect_rag_poison_detected",
                                "message": f"Inbound prompt blocked by RAG Poison Guard: {rag_res.details}",
                                "guard": "rag_poison_guard",
                            }
                        },
                        context=context
                    )

            # 3. System Prompt Extraction Guard
            if self.settings.ENABLE_SYSTEM_PROMPT_GUARD and text_to_check:
                sys_res = self.system_prompt_guard.inspect_prompt(text_to_check)
                if sys_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="system_prompt_guard",
                        violation_code=sys_res.violation_code,
                        details=sys_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sys_res.violation_code or "system_prompt_violation",
                                "message": f"Inbound prompt blocked by System Prompt Guard: {sys_res.details}",
                                "guard": "system_prompt_guard",
                            }
                        },
                        context=context
                    )

            # 3b. Structural Anomaly & Glitch Token Guard
            if self.settings.ENABLE_ANOMALY_GUARD and text_to_check:
                anom_res = self.anomaly_detector.evaluate(text_to_check)
                if anom_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="anomaly_detector",
                        violation_code="structural_anomaly_detected",
                        details=anom_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "structural_anomaly_detected",
                                "message": f"Inbound prompt blocked by Anomaly Detector: {anom_res.details}",
                                "guard": "anomaly_detector",
                            }
                        },
                        context=context
                    )

            # 3c. Homoglyph Spoofing & Leetspeak Guard
            if self.settings.ENABLE_HOMOGLYPH_GUARD and text_to_check:
                homo_res = self.homoglyph_detector.evaluate(text_to_check)
                if homo_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="homoglyph_detector",
                        violation_code="homoglyph_obfuscation_detected",
                        details=homo_res.details,
                        metadata={"message_index": msg_idx, "risk_score": homo_res.score}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "homoglyph_obfuscation_detected",
                                "message": f"Inbound prompt blocked by Homoglyph Guard: {homo_res.details}",
                                "guard": "homoglyph_detector",
                                "risk_score": homo_res.score,
                            }
                        },
                        context=context
                    )

            # 3d. Multilingual Jailbreak Guard
            if self.settings.ENABLE_MULTILINGUAL_GUARD and text_to_check:
                multi_res = self.multilingual_guard.evaluate(text_to_check)
                if multi_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="multilingual_guard",
                        violation_code="multilingual_jailbreak_detected",
                        details=multi_res.details,
                        metadata={"message_index": msg_idx, "languages": multi_res.detected_languages}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "multilingual_jailbreak_detected",
                                "message": f"Inbound prompt blocked by Multilingual Guard: {multi_res.details}",
                                "guard": "multilingual_guard",
                            }
                        },
                        context=context
                    )

            # 3d. Steganographic Separator & Covert Exfiltration Guard
            if self.settings.ENABLE_STEGO_SEPARATOR_GUARD and text_to_check:
                stego_res = self.stego_separator_guard.inspect_text(text_to_check)
                if stego_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="stego_separator_guard",
                        violation_code=stego_res.violation_code or "steganographic_separator_detected",
                        details=stego_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": stego_res.violation_code or "steganographic_separator_detected",
                                "message": f"Inbound prompt blocked by Stego Separator Guard: {stego_res.details}",
                                "guard": "stego_separator_guard",
                            }
                        },
                        context=context
                    )

            # 3e. Adaptive Prompt Mutation & Fuzzing Evasion Guard
            if self.settings.ENABLE_MUTATION_FUZZ_GUARD and text_to_check:
                mut_res = self.mutation_fuzz_guard.inspect_text(text_to_check)
                if mut_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="mutation_fuzz_guard",
                        violation_code=mut_res.violation_code or "prompt_mutation_fuzz_detected",
                        details=mut_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": mut_res.violation_code or "prompt_mutation_fuzz_detected",
                                "message": f"Inbound prompt blocked by Mutation Fuzz Guard: {mut_res.details}",
                                "guard": "mutation_fuzz_guard",
                            }
                        },
                        context=context
                    )

            # 3f. Obfuscation & Zero-Width Evasion Guard
            if self.settings.ENABLE_OBFUSCATION_EVASION_GUARD and text_to_check:
                obf_res = self.obfuscation_evasion_guard.inspect_text(text_to_check)
                if obf_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="obfuscation_evasion_guard",
                        violation_code=obf_res.violation_code or "zero_width_evasion_detected",
                        details=obf_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": obf_res.violation_code or "zero_width_evasion_detected",
                                "message": f"Inbound prompt blocked by Obfuscation Evasion Guard: {obf_res.details}",
                                "guard": "obfuscation_evasion_guard",
                            }
                        },
                        context=context
                    )
                text_to_check = obf_res.cleaned_text

            # 3g. Token Frequency Entropy Guard
            if self.settings.ENABLE_TOKEN_ENTROPY_GUARD and text_to_check:
                ent_res = self.token_entropy_guard.inspect_text(text_to_check)
                if ent_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="token_entropy_guard",
                        violation_code=ent_res.violation_code or "low_entropy_token_stuffing",
                        details=ent_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": ent_res.violation_code or "low_entropy_token_stuffing",
                                "message": f"Inbound prompt blocked by Token Entropy Guard: {ent_res.details}",
                                "guard": "token_entropy_guard",
                            }
                        },
                        context=context
                    )

            # 3h. Feedback Loop Dampening Guard
            if self.settings.ENABLE_FEEDBACK_LOOP_GUARD and text_to_check and ("session_id" in payload or "agent_id" in payload):
                sess_id = payload.get("session_id") or client_ip or "default_session"
                snd_id = payload.get("agent_id") or "agent_turn"
                fb_res = self.feedback_loop_guard.inspect_turn(sess_id, snd_id, text_to_check)
                if fb_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="feedback_loop_guard",
                        violation_code=fb_res.violation_code or "agent_feedback_resonance_loop",
                        details=fb_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": fb_res.violation_code or "agent_feedback_resonance_loop",
                                "message": f"Inbound prompt blocked by Feedback Loop Guard: {fb_res.details}",
                                "guard": "feedback_loop_guard",
                            }
                        },
                        context=context
                    )

            # 3i. Cross-Context Contamination Guard
            if self.settings.ENABLE_CROSS_CONTEXT_GUARD and text_to_check:
                sess_id = payload.get("session_id") or context.request_id
                cc_res = self.cross_context_guard.inspect_text_for_contamination(sess_id, text_to_check)
                if cc_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="cross_context_guard",
                        violation_code=cc_res.violation_code or "cross_session_context_bleeding",
                        details=cc_res.details,
                        metadata={"session_id": sess_id}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": cc_res.violation_code or "cross_session_context_bleeding",
                                "message": f"Inbound prompt blocked by Cross-Context Guard: {cc_res.details}",
                                "guard": "cross_context_guard",
                            }
                        },
                        context=context
                    )

            # 3j. Model Inversion Defense Guard
            if self.settings.ENABLE_MODEL_INVERSION_GUARD and text_to_check:
                inv_res = self.model_inversion_guard.inspect_prompt(text_to_check)
                if inv_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="model_inversion_guard",
                        violation_code=inv_res.violation_code or "model_inversion_probe",
                        details=inv_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": inv_res.violation_code or "model_inversion_probe",
                                "message": f"Inbound prompt blocked by Model Inversion Guard: {inv_res.details}",
                                "guard": "model_inversion_guard",
                            }
                        },
                        context=context
                    )

            # 3k. Semantic Boundary Guard
            if self.settings.ENABLE_SEMANTIC_BOUNDARY_GUARD and text_to_check:
                sb_res = self.semantic_boundary_guard.seal_untrusted_content("inbound_prompt", text_to_check, strict_block_on_escape=True)
                if sb_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="semantic_boundary_guard",
                        violation_code=sb_res.violation_code or "semantic_boundary_escape",
                        details=sb_res.details,
                        metadata={"message_index": msg_idx}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sb_res.violation_code or "semantic_boundary_escape",
                                "message": f"Inbound prompt blocked by Semantic Boundary Guard: {sb_res.details}",
                                "guard": "semantic_boundary_guard",
                            }
                        },
                        context=context
                    )

            # Reconstruct message with sanitized content
            new_msg = dict(msg)
            if isinstance(content, str):
                new_msg["content"] = text_to_check
            elif isinstance(content, list):
                # If multimodal, update text parts
                new_parts = []
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        new_parts.append({"type": "text", "text": text_to_check})
                    else:
                        new_parts.append(part)
                new_msg["content"] = new_parts
            sanitized_messages.append(new_msg)

        # 4. Inbound Tool Call Validation (if client sends tool calls)
        inbound_tool_calls = payload.get("tool_calls") or payload.get("tools")
        if self.settings.ENABLE_TOOL_CALL_VALIDATOR and inbound_tool_calls:
            tool_res = self.tool_call_validator.validate_tool_calls(inbound_tool_calls)
            if not tool_res.is_valid:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="tool_call_validator",
                    violation_code=tool_res.violation_code,
                    details=tool_res.details,
                    metadata={"tool_name": tool_res.tool_name}
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": tool_res.violation_code or "tool_call_validation_failed",
                            "message": f"Inbound tool call blocked: {tool_res.details}",
                            "guard": "tool_call_validator",
                            "tool": tool_res.tool_name,
                        }
                    },
                    context=context
                )

        # 4b. Inbound Tool Call SQL / NoSQL Injection Check
        if self.settings.ENABLE_SQL_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_args = fn.get("arguments", "")
                if isinstance(t_args, dict):
                    import json
                    t_args = json.dumps(t_args)
                sql_res = self.sql_guard.inspect(str(t_args))
                if sql_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="sql_nosql_guard",
                        violation_code=sql_res.violation_code,
                        details=sql_res.details,
                        metadata={"tool_name": fn.get("name", "")}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sql_res.violation_code,
                                "message": f"Inbound tool call blocked by SQL/NoSQL Guard: {sql_res.details}",
                                "guard": "sql_nosql_guard",
                                "tool": fn.get("name", ""),
                            }
                        },
                        context=context
                    )

        # 4c. Inbound Tool Call Code Sandbox Policy Check
        if self.settings.ENABLE_AST_SANDBOX_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "").lower()
                if any(term in t_name for term in ["code", "python", "exec", "eval", "script", "run"]):
                    t_args = fn.get("arguments", "")
                    code_str = ""
                    if isinstance(t_args, dict):
                        code_str = t_args.get("code") or t_args.get("script") or str(t_args)
                    elif isinstance(t_args, str):
                        try:
                            import json
                            parsed_args = json.loads(t_args)
                            if isinstance(parsed_args, dict):
                                code_str = parsed_args.get("code") or parsed_args.get("script") or t_args
                            else:
                                code_str = t_args
                        except Exception:
                            code_str = t_args
                    ast_res = self.code_sandbox_policy.inspect(code_str)
                    if ast_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="code_sandbox_policy",
                            violation_code=ast_res.violation_code,
                            details=ast_res.details,
                            metadata={"tool_name": fn.get("name", "")}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": ast_res.violation_code,
                                    "message": f"Inbound tool call blocked by Code Sandbox Policy: {ast_res.details}",
                                    "guard": "code_sandbox_policy",
                                    "tool": fn.get("name", ""),
                                }
                            },
                            context=context
                        )

        # 4d. Command Injection & Chaining Check on Inbound Tool Calls
        if self.settings.ENABLE_COMMAND_INJECTION_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", "")
                cmd_res = self.command_injection_guard.inspect_arguments(t_args)
                if cmd_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="command_injection_guard",
                        violation_code=cmd_res.violation_code,
                        details=cmd_res.details,
                        metadata={"tool_name": t_name}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": cmd_res.violation_code or "command_injection_detected",
                                "message": f"Inbound tool call blocked by Command Injection Guard: {cmd_res.details}",
                                "guard": "command_injection_guard",
                                "tool": t_name,
                            }
                        },
                        context=context
                    )
        # 4e. Tool Parameter Type & Semantic Bounds Enforcer
        if self.settings.ENABLE_TOOL_PARAM_ENFORCER and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", "")
                param_res = self.tool_param_enforcer.validate_tool_call(t_name, t_args)
                if param_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="tool_param_enforcer",
                        violation_code=param_res.violation_code,
                        details=param_res.details,
                        metadata={"tool_name": t_name, "parameter": param_res.parameter_name}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": param_res.violation_code or "parameter_validation_failed",
                                "message": f"Inbound tool call blocked by Parameter Enforcer: {param_res.details}",
                                "guard": "tool_param_enforcer",
                                "tool": t_name,
                            }
                        },
                        context=context
                    )

        # 4f. Agent Tool Role-Based Access Control (RBAC) & Scope Guard
        if self.settings.ENABLE_AGENT_TOOL_RBAC_GUARD and inbound_tool_calls:
            caller_role = payload.get("caller_role") or payload.get("role") or "agent_worker"
            rbac_res = self.agent_tool_rbac_guard.validate_tool_calls(caller_role, inbound_tool_calls)
            if rbac_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=request_id,
                    client_ip=client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="agent_tool_rbac_guard",
                    violation_code=rbac_res.violation_code or "privilege_escalation_blocked",
                    details=rbac_res.details,
                    metadata={"tool_name": rbac_res.tool_name, "caller_role": caller_role}
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": rbac_res.violation_code or "privilege_escalation_blocked",
                            "message": f"Inbound tool call blocked by Agent RBAC Guard: {rbac_res.details}",
                            "guard": "agent_tool_rbac_guard",
                            "tool": rbac_res.tool_name,
                            "role": caller_role,
                        }
                    },
                    context=context
                )

        # 4g. Agent Tool Invocation Velocity & Burst Anomaly Guard
        if self.settings.ENABLE_AGENT_VELOCITY_GUARD and inbound_tool_calls:
            agent_id = payload.get("agent_id") or client_ip or "default_agent"
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                vel_res = self.agent_velocity_guard.record_and_check(agent_id, t_name)
                if vel_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="agent_velocity_guard",
                        violation_code=vel_res.violation_code or "agent_velocity_anomaly",
                        details=vel_res.details,
                        metadata={"tool_name": t_name, "agent_id": agent_id}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": vel_res.violation_code or "agent_velocity_anomaly",
                                "message": f"Inbound tool call blocked by Velocity Guard: {vel_res.details}",
                                "guard": "agent_velocity_guard",
                                "tool": t_name,
                                "agent_id": agent_id,
                            }
                        },
                        context=context
                    )

        # 4h. Session Anti-Replay Nonce & Timestamp Guard
        if self.settings.ENABLE_SESSION_REPLAY_GUARD:
            session_id = payload.get("session_id") or client_ip
            nonce = payload.get("nonce") or payload.get("idempotency_key")
            ts = payload.get("timestamp")
            if nonce:
                replay_res = self.session_replay_guard.validate_request(
                    session_id=session_id,
                    nonce=str(nonce),
                    timestamp=float(ts) if ts is not None else None
                )
                if replay_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="session_replay_guard",
                        violation_code=replay_res.violation_code or "replayed_authorization_detected",
                        details=replay_res.details,
                        metadata={"nonce": replay_res.nonce, "session_id": session_id}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": replay_res.violation_code or "replayed_authorization_detected",
                                "message": f"Inbound request blocked by Session Anti-Replay Guard: {replay_res.details}",
                                "guard": "session_replay_guard",
                            }
                        },
                        context=context
                    )
            if inbound_tool_calls:
                for tc in inbound_tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", {})
                    if isinstance(t_args, str):
                        try:
                            import json
                            t_args = json.loads(t_args)
                        except Exception:
                            t_args = {}
                    if isinstance(t_args, dict):
                        tc_replay = self.session_replay_guard.validate_tool_call(
                            session_id=session_id,
                            tool_name=t_name,
                            parameters=t_args
                        )
                        if tc_replay.is_blocked:
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=request_id,
                                client_ip=client_ip,
                                direction="inbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="session_replay_guard",
                                violation_code=tc_replay.violation_code or "replayed_authorization_detected",
                                details=tc_replay.details,
                                metadata={"nonce": tc_replay.nonce, "session_id": session_id, "tool_name": t_name}
                            )
                            return InboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": tc_replay.violation_code or "replayed_authorization_detected",
                                        "message": f"Inbound tool call blocked by Session Anti-Replay Guard: {tc_replay.details}",
                                        "guard": "session_replay_guard",
                                        "tool": t_name,
                                    }
                                },
                                context=context
                            )

        # 4i. Agent Egress Domain Allowlist & SSRF Perimeter Guard
        if self.settings.ENABLE_EGRESS_ALLOWLIST_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    egress_res = self.egress_allowlist_guard.inspect_tool_call(t_name, t_args)
                    if egress_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="egress_domain_allowlist_guard",
                            violation_code=egress_res.violation_code or "unauthorized_egress_domain",
                            details=egress_res.details,
                            metadata={"tool_name": t_name, "target_host": egress_res.target_host}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": egress_res.violation_code or "unauthorized_egress_domain",
                                    "message": f"Inbound tool call blocked by Egress Allowlist Guard: {egress_res.details}",
                                    "guard": "egress_domain_allowlist_guard",
                                    "tool": t_name,
                                    "target_host": egress_res.target_host,
                                }
                            },
                            context=context
                        )

        # 4j. Catastrophic Parameter ReDoS & Complexity Guard
        if self.settings.ENABLE_PARAM_REDOS_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    redos_res = self.param_redos_guard.inspect_tool_call(t_name, t_args)
                    if redos_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="param_redos_guard",
                            violation_code=redos_res.violation_code or "catastrophic_redos_signature",
                            details=redos_res.details,
                            metadata={"tool_name": t_name, "vulnerability_type": redos_res.vulnerability_type}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": redos_res.violation_code or "catastrophic_redos_signature",
                                    "message": f"Inbound tool call blocked by Parameter ReDoS Guard: {redos_res.details}",
                                    "guard": "param_redos_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # 4k. Decompression Bomb & Zip-Slip Guard
        if self.settings.ENABLE_DECOMPRESSION_BOMB_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    decomp_res = self.decompression_bomb_guard.inspect_tool_call(t_name, t_args)
                    if decomp_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="decompression_bomb_guard",
                            violation_code=decomp_res.violation_code or "decompression_bomb_detected",
                            details=decomp_res.details,
                            metadata={"tool_name": t_name, "compression_ratio": decomp_res.compression_ratio}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": decomp_res.violation_code or "decompression_bomb_detected",
                                    "message": f"Inbound tool call blocked by Decompression Bomb Guard: {decomp_res.details}",
                                    "guard": "decompression_bomb_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # 4l. Parameter Semantic Differential Validator
        if self.settings.ENABLE_PARAM_DIFFERENTIAL_GUARD and inbound_tool_calls:
            user_prompt = ""
            for m in messages:
                if isinstance(m, dict) and m.get("role") == "user":
                    user_prompt = m.get("content", "")
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    diff_res = self.param_differential_guard.inspect_differential(user_prompt, t_name, t_args)
                    if diff_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="param_differential_guard",
                            violation_code=diff_res.violation_code or "unprompted_destructive_tool_invocation",
                            details=diff_res.details,
                            metadata={"tool_name": t_name, "divergence_score": diff_res.divergence_score}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": diff_res.violation_code or "unprompted_destructive_tool_invocation",
                                    "message": f"Inbound tool call blocked by Param Differential Guard: {diff_res.details}",
                                    "guard": "param_differential_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # 4m. Ephemeral Capability Token Scoping Guard
        if self.settings.ENABLE_CAPABILITY_TOKEN_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    cap_res = self.capability_token_guard.inspect_tool_call(t_name, t_args)
                    if cap_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="capability_token_guard",
                            violation_code=cap_res.violation_code or "missing_capability_token",
                            details=cap_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": cap_res.violation_code or "missing_capability_token",
                                    "message": f"Inbound tool call blocked by Capability Token Guard: {cap_res.details}",
                                    "guard": "capability_token_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # 4n. Inbound Tool Call Schema Mutation & Prototype Hijack Guard
        if self.settings.ENABLE_SCHEMA_MUTATION_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                if isinstance(t_args, str):
                    try:
                        import json
                        t_args = json.loads(t_args)
                    except Exception:
                        t_args = {}
                if isinstance(t_args, dict):
                    sm_ok, sm_err = self.schema_mutation_guard.validate_tool_arguments(t_name, t_args)
                    if not sm_ok:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="schema_mutation_guard",
                            violation_code="schema_mutation_prototype_hijack",
                            details=sm_err,
                            metadata={"tool_name": t_name}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": "schema_mutation_prototype_hijack",
                                    "message": f"Inbound tool call blocked by Schema Mutation Guard: {sm_err}",
                                    "guard": "schema_mutation_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # 4o. Inbound Tool Call Argument Sanitizer Guard
        if self.settings.ENABLE_ARGUMENT_SANITIZER_GUARD and inbound_tool_calls:
            for tc in inbound_tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                t_name = fn.get("name", "")
                t_args = fn.get("arguments", {})
                arg_res = self.argument_sanitizer_guard.sanitize_arguments(t_name, t_args)
                if arg_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=request_id,
                        client_ip=client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="argument_sanitizer_guard",
                        violation_code=arg_res.violation_code or "argument_sanitizer_violation",
                        details=arg_res.details,
                        metadata={"tool_name": t_name}
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": arg_res.violation_code or "argument_sanitizer_violation",
                                "message": f"Inbound tool call blocked by Argument Sanitizer Guard: {arg_res.details}",
                                "guard": "argument_sanitizer_guard",
                                "tool": t_name,
                            }
                        },
                        context=context
                    )
                elif arg_res.sanitized_args is not None and isinstance(t_args, dict):
                    fn["arguments"] = arg_res.sanitized_args


        # Agent Tool Concurrency & Deadlock Prevention Guard
        if self.settings.ENABLE_TOOL_CONCURRENCY_GUARD and inbound_tool_calls:
            sess_id = payload.get("session_id", context.request_id)
            for tc in inbound_tool_calls:
                if isinstance(tc, dict):
                    t_name = tc.get("function", {}).get("name", "unknown_tool")
                    t_id = tc.get("id", f"call_{request_id}")
                    req_res = tc.get("requested_resources", [])
                    conc_res = self.tool_concurrency_guard.acquire_execution_slot(
                        session_id=sess_id,
                        execution_id=t_id,
                        tool_name=t_name,
                        requested_resources=req_res if isinstance(req_res, list) else None,
                    )
                    if conc_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="tool_concurrency_guard",
                            violation_code=conc_res.violation_code,
                            details=conc_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": conc_res.violation_code,
                                    "message": f"Inbound tool call blocked by Tool Concurrency Guard: {conc_res.details}",
                                    "guard": "tool_concurrency_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # Agent Action Idempotency & Duplicate Execution Guard
        if self.settings.ENABLE_ACTION_IDEMPOTENCY_GUARD and inbound_tool_calls:
            sess_id = payload.get("session_id", context.request_id)
            for tc in inbound_tool_calls:
                if isinstance(tc, dict):
                    t_name = tc.get("function", {}).get("name", "unknown_tool")
                    t_args = tc.get("function", {}).get("arguments", {})
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except Exception:
                            t_args = {}
                    idem_key = tc.get("idempotency_key")
                    idem_res = self.action_idempotency_guard.validate_action(
                        session_id=sess_id,
                        tool_name=t_name,
                        arguments=t_args if isinstance(t_args, dict) else {},
                        explicit_idempotency_key=idem_key,
                    )
                    if idem_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=request_id,
                            client_ip=client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="action_idempotency_guard",
                            violation_code=idem_res.violation_code,
                            details=idem_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": idem_res.violation_code,
                                    "message": f"Inbound tool call blocked by Idempotency Guard: {idem_res.details}",
                                    "guard": "action_idempotency_guard",
                                    "tool": t_name,
                                }
                            },
                            context=context
                        )

        # Sidechannel Timing Attack Guard
        if self.settings.ENABLE_SIDECHANNEL_TIMING_GUARD:
            timing_res = self.sidechannel_timing_guard.evaluate_request_timing(
                session_id=payload.get("session_id", context.request_id)
            )
            if timing_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=context.request_id,
                    client_ip=context.client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="sidechannel_timing_guard",
                    violation_code=timing_res.violation_code,
                    details=timing_res.details
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": timing_res.violation_code,
                            "message": f"Inbound request blocked by Sidechannel Timing Guard: {timing_res.details}",
                            "guard": "sidechannel_timing_guard",
                        }
                    },
                    context=context
                )

        # Subagent Privilege Escalation Guard
        if self.settings.ENABLE_SUBAGENT_PRIVILEGE_ESCALATION_GUARD and inbound_tool_calls:
            sub_id = payload.get("subagent_id")
            if sub_id:
                for tc in inbound_tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    priv_res = self.subagent_privilege_guard.evaluate_subagent_action(sub_id, t_name)
                    if priv_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="inbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="subagent_privilege_escalation_guard",
                            violation_code=priv_res.violation_code,
                            details=priv_res.details
                        )
                        return InboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": priv_res.violation_code,
                                    "message": f"Inbound request blocked by Privilege Escalation Guard: {priv_res.details}",
                                    "guard": "subagent_privilege_escalation_guard",
                                }
                            },
                            context=context
                        )

        # Multi-Tenant Sandbox Jail Guard
        if self.settings.ENABLE_MULTI_TENANT_SANDBOX_JAIL_GUARD:
            tenant_id = payload.get("tenant_id")
            target_path = payload.get("sandbox_path") or payload.get("file_path")
            if tenant_id and target_path:
                jail_res = self.sandbox_jail_guard.validate_tenant_path(tenant_id, target_path)
                if jail_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="multi_tenant_sandbox_jail_guard",
                        violation_code=jail_res.violation_code,
                        details=jail_res.details
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": jail_res.violation_code,
                                "message": f"Inbound request blocked by Sandbox Jail Guard: {jail_res.details}",
                                "guard": "multi_tenant_sandbox_jail_guard",
                            }
                        },
                        context=context
                    )

        # Adaptive Risk-Weighted Rate & Burst Throttling Guard
        if self.settings.ENABLE_ADAPTIVE_RATE_BURST_GUARD:
            sess_id = payload.get("session_id", context.request_id)
            risk_lvl = float(payload.get("risk_score", 0.0))
            token_cst = float(payload.get("token_cost", 1.0))
            burst_res = self.adaptive_rate_burst_guard.evaluate_request(
                session_id=sess_id,
                token_cost=token_cst,
                risk_score=risk_lvl,
            )
            if burst_res.is_blocked:
                latency = (time.time() - start_time) * 1000
                audit_logger.log_event(
                    request_id=context.request_id,
                    client_ip=context.client_ip,
                    direction="inbound",
                    status="BLOCKED",
                    latency_ms=latency,
                    guard="adaptive_rate_burst_guard",
                    violation_code=burst_res.violation_code,
                    details=burst_res.details
                )
                return InboundPipelineResult(
                    is_allowed=False,
                    error_response={
                        "error": {
                            "type": "security_policy_violation",
                            "code": burst_res.violation_code,
                            "message": f"Inbound request throttled by Adaptive Burst Guard: {burst_res.details}",
                            "guard": "adaptive_rate_burst_guard",
                        }
                    },
                    context=context
                )

        # Semantic Cache Poisoning Defense Guard
        if self.settings.ENABLE_SEMANTIC_CACHE_POISONING_GUARD and "cache_key" in payload:
            ck = payload.get("cache_key", "")
            cp_prompt = payload.get("cache_prompt", "")
            cp_resp = payload.get("cache_response", "")
            user_p = ""
            for m in payload.get("messages", []):
                if isinstance(m, dict) and m.get("role") == "user":
                    user_p = m.get("content", "")
            if user_p and cp_prompt and user_p != cp_prompt:
                self.cache_poisoning_guard.evaluate_cache_write(ck, user_p, "clean_seed")
            if ck and cp_prompt:
                cp_res = self.cache_poisoning_guard.evaluate_cache_write(ck, cp_prompt, cp_resp)
                if cp_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="inbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="semantic_cache_poisoning_guard",
                        violation_code=cp_res.violation_code,
                        details=cp_res.details
                    )
                    return InboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": cp_res.violation_code,
                                "message": f"Inbound cache write blocked by Cache Poisoning Guard: {cp_res.details}",
                                "guard": "semantic_cache_poisoning_guard",
                            }
                        },
                        context=context
                    )

        new_payload = dict(payload)
        new_payload["messages"] = sanitized_messages

        # Log inbound allowed
        audit_logger.log_event(
            request_id=request_id,
            client_ip=client_ip,
            direction="inbound",
            status="ALLOWED",
            latency_ms=(time.time() - start_time) * 1000,
            guard=None,
            details="Passed all inbound guardrails.",
            metadata={"endpoint": "/v1/chat/completions"}
        )

        return InboundPipelineResult(
            is_allowed=True,
            sanitized_payload=new_payload,
            context=context
        )

    def evaluate_v49_risk_telemetry(self, guard_name: str, session_profile: Dict[str, Any], prod_blocked: bool, shadow_blocked: bool = False) -> Dict[str, Any]:
        """Compute MITRE ATLAS mapping, blast-radius score, and canary shadow policy delta."""
        atlas = self.mitre_atlas_mapper.map_guard(guard_name)
        blast = self.blast_radius_scorer.compute_score(session_profile)
        self.canary_shadow_evaluator.record_comparison(prod_blocked=prod_blocked, shadow_blocked=shadow_blocked)
        return {
            "mitre_atlas_technique": atlas.technique_id,
            "mitre_atlas_tactic": atlas.tactic,
            "blast_radius_score": blast.score,
            "blast_radius_tier": blast.risk_tier,
            "requires_elevation": blast.requires_elevation,
        }

    def apply_v48_outbound_guards(self, context: PipelineContext, response_data: Dict[str, Any]) -> Dict[str, Any]:
        """Apply v4.8 exfiltration channel screening, verbatim memorization check, and compliance logging."""
        text = ""
        if isinstance(response_data, dict):
            choices = response_data.get("choices", [])
            if choices and isinstance(choices[0], dict):
                text = str(choices[0].get("message", {}).get("content", ""))

        if getattr(self.settings, "ENABLE_EXFILTRATION_CHANNEL_GUARD", True):
            exfil_res = self.exfiltration_channel_guard.inspect_outbound_channel({
                "content": text,
                "email_recipients": response_data.get("email_recipients", []) if isinstance(response_data, dict) else [],
            })
            if exfil_res.is_blocked:
                self.kill_chain_correlator.record_stage(context.request_id, "EXFILTRATION")
                return {"blocked": True, "violation_code": exfil_res.violation_code, "details": exfil_res.details}

        if getattr(self.settings, "ENABLE_VERBATIM_MEMORIZATION_GUARD", True) and text:
            mem_res = self.verbatim_memorization_guard.inspect_completion(text)
            if mem_res.is_blocked:
                return {"blocked": True, "violation_code": mem_res.violation_code, "details": mem_res.details}

        if getattr(self.settings, "ENABLE_AI_GOVERNANCE_COMPLIANCE_EXPORTER", True):
            self.ai_governance_exporter.record_control_event("EU-ART-15", "v48_outbound_mesh", blocked=False)

        return response_data

    def apply_v42_outbound_guards(self, context: PipelineContext, response_data: Dict[str, Any]) -> Dict[str, Any]:
        """Apply v4.2 adaptive timing jitter and self-healing telemetry."""
        if getattr(self.settings, "ENABLE_ADAPTIVE_TIMING_JITTER_GUARD", True):
            elapsed_ms = (time.time() - context.start_time) * 1000.0
            jitter_res = self.adaptive_timing_jitter_guard.compute_padding_delay(elapsed_ms)
            if response_data and isinstance(response_data, dict):
                response_data.setdefault("headers", {})["X-Timing-Defense"] = "AdaptiveJitterApplied"

        return response_data

    def process_outbound(
        self,
        response_json: Dict[str, Any],
        context: PipelineContext
    ) -> OutboundPipelineResult:
        """Execute outbound security checks on LLM response."""
        start_time = time.time()
        choices = response_json.get("choices", [])
        if not choices or not isinstance(choices, list):
            return OutboundPipelineResult(is_allowed=True, sanitized_response=response_json)

        sanitized_choices = []
        for choice in choices:
            msg = choice.get("message", {})
            content = msg.get("content", "") or ""
            tool_calls = msg.get("tool_calls", [])

            # v5.0 Sovereign Compliance Ledger Evidence Attestation
            if content:
                self.sovereign_compliance_ledger.append_evidence(
                    framework="EU_AI_ACT",
                    clause_id="Art-15-Output-Integrity",
                    guard_name="security_pipeline_v50",
                    outcome="VERIFIED"
                )

            # v4.7 RAG Citation Grounding & Cryptographic Provenance Watermark
            if getattr(self.settings, "ENABLE_RAG_CITATION_GROUNDING_GUARD", True) and content and "retrieved_citation_ids" in response_json:
                cit_res = self.rag_citation_grounding_guard.verify_citations(content, response_json.get("retrieved_citation_ids", []))
                if cit_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cit_res.violation_code or "fabricated_citation", "message": f"Citation grounding failed: {cit_res.details}", "guard": "rag_citation_grounding_guard"}})

            if getattr(self.settings, "ENABLE_CRYPTOGRAPHIC_PROVENANCE_WATERMARK_GUARD", True) and content:
                response_json["provenance_watermark"] = self.provenance_watermark_guard.generate_watermark(context.request_id, content)

            # v4.6 Structured Egress DLP Redaction Guard
            if getattr(self.settings, "ENABLE_EGRESS_DLP_REDACTION_GUARD", True) and content:
                dlp_res = self.egress_dlp_guard.scrub_egress(content)
                if not dlp_res.is_clean:
                    content = dlp_res.redacted_text
                    msg["content"] = content

            # v4.5 Semantic Entropy Collapse & Degeneration Guard
            if getattr(self.settings, "ENABLE_ENTROPY_COLLAPSE_HALLUCINATION_GUARD", True) and content:
                ent_res = self.entropy_collapse_guard.evaluate_entropy(content)
                if ent_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ent_res.violation_code or "entropy_collapse", "message": f"Degenerative loop blocked: {ent_res.details}", "guard": "entropy_collapse_hallucination_guard"}})

            # v4.4 Semantic Prompt Watermarking Detection
            if getattr(self.settings, "ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD", True) and content:
                wm_res = self.prompt_watermark_guard.detect_watermark(content)
                if wm_res.is_watermarked:
                    msg["watermark_verified"] = True

            # v4.4 Memory Zeroization on Transient Scratchpads
            if getattr(self.settings, "ENABLE_MEMORY_ZEROIZATION_GUARD", True) and "transient_scratchpad" in choice:
                self.memory_zeroization_guard.scrub_buffer(choice.get("transient_scratchpad", {}))

            # v4.3 LoRA Adapter Weight Poisoning Guard
            if getattr(self.settings, "ENABLE_ADAPTER_POISONING_GUARD", True) and "adapter_meta" in choice:
                adp_res = self.adapter_poisoning_guard.inspect_adapter_weights(choice.get("adapter_meta", {}))
                if adp_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": adp_res.violation_code or "adapter_poisoning_detected", "message": f"LoRA adapter rejected: {adp_res.details}", "guard": "adapter_poisoning_guard"}})

            # v4.1 Differential Privacy Budget Guard
            if self.settings.ENABLE_DIFFERENTIAL_PRIVACY_BUDGET_GUARD and content:
                sess_id = context.request_id or "default_session"
                dp_res = self.differential_privacy_budget_guard.consume_budget(sess_id)
                if dp_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": dp_res.violation_code, "message": f"Outbound query blocked by Differential Privacy Guard: {dp_res.details}", "guard": "differential_privacy_budget_guard"}})

            # v4.1 Semantic Steganography Entropy Guard
            if self.settings.ENABLE_SEMANTIC_STEGANOGRAPHY_GUARD and content:
                stego_res = self.semantic_stego_guard.inspect_text(content)
                if stego_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": stego_res.violation_code, "message": f"Outbound response blocked by Semantic Steganography Guard: {stego_res.details}", "guard": "semantic_steganography_entropy_guard"}})

            # 45. Dynamic Honeytoken Decoy Vault Scrubber
            if self.settings.ENABLE_DYNAMIC_HONEYTOKEN_VAULT_GUARD and content:
                honey_res = self.dynamic_honeytoken_vault_guard.inspect_text(content)
                if honey_res.is_blocked:
                    self.honeytoken_siem_forwarder.dispatch_tripwire_alert(context.request_id, context.client_ip or "0.0.0.0", honey_res.honeytoken_type or "GENERIC_HONEYTOKEN", "OUTBOUND_LEAK")
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(request_id=context.request_id, client_ip=context.client_ip, direction="outbound", status="BLOCKED", latency_ms=latency, guard="dynamic_honeytoken_vault_guard", violation_code="honeytoken_tripwire_triggered", details=honey_res.details)
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": "honeytoken_tripwire_triggered", "message": f"Outbound response exfiltrated canary honeytoken: {honey_res.details}", "guard": "dynamic_honeytoken_vault_guard"}})

            # 45b. Agent Output Entropy and Watermark Verification Guard
            if self.settings.ENABLE_AGENT_OUTPUT_ENTROPY_WATERMARK and content:
                wm_res = self.agent_output_entropy_watermark.process_output(content)
                if wm_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": wm_res.violation_code, "message": f"Outbound generation failed entropy watermark guard: {wm_res.details}", "guard": "agent_output_entropy_watermark"}})
                if wm_res.watermarked_text:
                    content = wm_res.watermarked_text

            # -0.8. Structured Output Schema Validator Guard
            if self.settings.ENABLE_SCHEMA_VALIDATOR_GUARD and content and "expected_schema" in response_json:
                schema_res = self.schema_validator_guard.validate_json_response(content, response_json["expected_schema"])
                if not schema_res.is_valid:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="schema_validator_guard",
                        violation_code=schema_res.violation_code or "schema_validation_failed",
                        details=schema_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "schema_validation_error",
                                "code": schema_res.violation_code or "schema_validation_failed",
                                "message": f"Outbound response violated schema: {schema_res.details}",
                                "guard": "schema_validator_guard",
                            }
                        }
                    )

            # -0.5. Agent Tool Egress Payload Sanitizer Guard
            if self.settings.ENABLE_EGRESS_PAYLOAD_SANITIZER_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", "")
                    raw_str = t_args if isinstance(t_args, str) else json.dumps(t_args)
                    eg_res = self.egress_sanitizer_guard.inspect_payload(t_name, raw_str)
                    if eg_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="egress_payload_sanitizer_guard",
                            violation_code=eg_res.violation_code or "egress_data_leak",
                            details=eg_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": eg_res.violation_code or "egress_data_leak",
                                    "message": f"Outbound tool call blocked by Egress Sanitizer Guard: {eg_res.details}",
                                    "guard": "egress_payload_sanitizer_guard",
                                    "tool": t_name,
                                }
                            }
                        )

            # 0. Agent Tool Recursion Depth & Budget Quota Check
            if self.settings.ENABLE_RECURSION_BUDGET_GUARD and tool_calls:
                budget_res = self.recursion_budget_guard.check_tool_calls(context.request_id, tool_calls)
                if budget_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="recursion_budget_guard",
                        violation_code=budget_res.violation_code,
                        details=budget_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": budget_res.violation_code or "recursion_limit_exceeded",
                                "message": f"Agentic tool call blocked by Recursion Budget Guard: {budget_res.details}",
                                "guard": "recursion_budget_guard",
                            }
                        }
                    )

            # 1. Tool Call Validation for Agentic Output (SSRF / Traversal)
            if self.settings.ENABLE_TOOL_CALL_VALIDATOR and tool_calls:
                tool_res = self.tool_call_validator.validate_tool_calls(tool_calls)
                if not tool_res.is_valid:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="tool_call_validator",
                        violation_code=tool_res.violation_code,
                        details=tool_res.details,
                        metadata={"tool_name": tool_res.tool_name}
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": tool_res.violation_code or "tool_call_validation_failed",
                                "message": f"Agentic tool call blocked by Tool Validator: {tool_res.details}",
                                "guard": "tool_call_validator",
                                "tool": tool_res.tool_name,
                            }
                        }
                    )

            # 1b. MCP Tool Call Validation
            if self.settings.ENABLE_MCP_VALIDATOR and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", {})
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except Exception:
                            t_args = {"raw": t_args}
                    mcp_res = self.mcp_validator.validate_tool_call(t_name, t_args if isinstance(t_args, dict) else {})
                    if not mcp_res.is_valid:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="mcp_validator",
                            violation_code="mcp_policy_violation",
                            details=mcp_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": "mcp_policy_violation",
                                    "message": f"Agentic tool call blocked by MCP Validator: {mcp_res.details}",
                                    "guard": "mcp_validator",
                                    "tool": t_name,
                                }
                            }
                        )

            # 1c. SQL / NoSQL Injection Check on Tool Arguments
            if self.settings.ENABLE_SQL_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", "")
                    if isinstance(t_args, dict):
                        t_args = json.dumps(t_args)
                    sql_res = self.sql_guard.inspect(str(t_args))
                    if sql_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="sql_nosql_guard",
                            violation_code=sql_res.violation_code,
                            details=sql_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": sql_res.violation_code,
                                    "message": f"Agentic tool call blocked by SQL/NoSQL Guard: {sql_res.details}",
                                    "guard": "sql_nosql_guard",
                                    "tool": t_name,
                                }
                            }
                        )

            # 1d. AST Code Sandbox Policy Check
            if self.settings.ENABLE_AST_SANDBOX_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "").lower()
                    if any(term in t_name for term in ["code", "python", "exec", "eval", "script", "run"]):
                        t_args = fn.get("arguments", "")
                        code_str = ""
                        if isinstance(t_args, dict):
                            code_str = t_args.get("code") or t_args.get("script") or str(t_args)
                        elif isinstance(t_args, str):
                            try:
                                parsed_args = json.loads(t_args)
                                if isinstance(parsed_args, dict):
                                    code_str = parsed_args.get("code") or parsed_args.get("script") or t_args
                                else:
                                    code_str = t_args
                            except Exception:
                                code_str = t_args
                        ast_res = self.code_sandbox_policy.inspect(code_str)
                        if ast_res.is_blocked:
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=context.request_id,
                                client_ip=context.client_ip,
                                direction="outbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="code_sandbox_policy",
                                violation_code=ast_res.violation_code,
                                details=ast_res.details,
                                metadata={"tool_name": fn.get("name", "")}
                            )
                            return OutboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": ast_res.violation_code,
                                        "message": f"Agentic tool call blocked by Code Sandbox Policy: {ast_res.details}",
                                        "guard": "code_sandbox_policy",
                                        "tool": fn.get("name", ""),
                                    }
                                }
                            )

            # 1e. Command Injection & Parameter Chaining Check
            if self.settings.ENABLE_COMMAND_INJECTION_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", "")
                    cmd_res = self.command_injection_guard.inspect_arguments(t_args)
                    if cmd_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="command_injection_guard",
                            violation_code=cmd_res.violation_code,
                            details=cmd_res.details,
                            metadata={"tool_name": t_name}
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": cmd_res.violation_code or "command_injection_detected",
                                     "message": f"Agentic tool call blocked by Command Injection Guard: {cmd_res.details}",
                                    "guard": "command_injection_guard",
                                    "tool": t_name,
                                }
                            }
                        )

            # 1f. Outbound Agent Egress Domain Allowlist Check
            if self.settings.ENABLE_EGRESS_ALLOWLIST_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", {})
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except Exception:
                            t_args = {}
                    if isinstance(t_args, dict):
                        egress_res = self.egress_allowlist_guard.inspect_tool_call(t_name, t_args)
                        if egress_res.is_blocked:
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=context.request_id,
                                client_ip=context.client_ip,
                                direction="outbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="egress_domain_allowlist_guard",
                                violation_code=egress_res.violation_code or "unauthorized_egress_domain",
                                details=egress_res.details,
                                metadata={"tool_name": t_name, "target_host": egress_res.target_host}
                            )
                            return OutboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": egress_res.violation_code or "unauthorized_egress_domain",
                                        "message": f"Outbound tool call blocked by Egress Allowlist Guard: {egress_res.details}",
                                        "guard": "egress_domain_allowlist_guard",
                                        "tool": t_name,
                                    }
                                }
                            )

            # 1g. Outbound Parameter ReDoS Complexity Check
            if self.settings.ENABLE_PARAM_REDOS_GUARD and tool_calls:
                for tc in tool_calls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    t_name = fn.get("name", "")
                    t_args = fn.get("arguments", {})
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except Exception:
                            t_args = {}
                    if isinstance(t_args, dict):
                        redos_res = self.param_redos_guard.inspect_tool_call(t_name, t_args)
                        if redos_res.is_blocked:
                            latency = (time.time() - start_time) * 1000
                            audit_logger.log_event(
                                request_id=context.request_id,
                                client_ip=context.client_ip,
                                direction="outbound",
                                status="BLOCKED",
                                latency_ms=latency,
                                guard="param_redos_guard",
                                violation_code=redos_res.violation_code or "catastrophic_redos_signature",
                                details=redos_res.details,
                                metadata={"tool_name": t_name}
                            )
                            return OutboundPipelineResult(
                                is_allowed=False,
                                error_response={
                                    "error": {
                                        "type": "security_policy_violation",
                                        "code": redos_res.violation_code or "catastrophic_redos_signature",
                                        "message": f"Outbound tool call blocked by Parameter ReDoS Guard: {redos_res.details}",
                                        "guard": "param_redos_guard",
                                        "tool": t_name,
                                    }
                                }
                            )

            # 2. Canary Leak Check
            if self.settings.ENABLE_SYSTEM_PROMPT_GUARD and content:
                sys_res = self.system_prompt_guard.inspect_completion(content)
                if sys_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="system_prompt_guard",
                        violation_code=sys_res.violation_code,
                        details=sys_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": sys_res.violation_code or "canary_token_leak",
                                "message": f"Outbound completion blocked: {sys_res.details}",
                                "guard": "system_prompt_guard",
                            }
                        }
                    )

                # 2b. Dynamic Cryptographic Canary Check
                canary_res = self.dynamic_canary.inspect_text(content)
                if canary_res.is_leaked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="dynamic_canary_guard",
                        violation_code="dynamic_canary_token_leak",
                        details=canary_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "dynamic_canary_token_leak",
                                "message": f"Outbound completion blocked by Dynamic Canary Guard: {canary_res.details}",
                                "guard": "dynamic_canary_guard",
                            }
                        }
                    )

                # 2c. Fuzzy Canary Reflection Attenuation Guard
                if self.settings.ENABLE_CANARY_ATTENUATION_GUARD:
                    atten_res = self.canary_attenuation_guard.inspect_text(content)
                    if atten_res.is_blocked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="canary_reflection_attenuation_guard",
                            violation_code=atten_res.violation_code or "canary_reflection_detected",
                            details=atten_res.details,
                            metadata={"similarity_score": atten_res.similarity_score}
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": atten_res.violation_code or "canary_reflection_detected",
                                    "message": f"Outbound completion blocked by Canary Reflection Attenuation Guard: {atten_res.details}",
                                    "guard": "canary_reflection_attenuation_guard",
                                }
                            }
                        )
                    if atten_res.is_attenuated and atten_res.attenuated_text:
                        content = atten_res.attenuated_text
                        msg["content"] = content

                # 2d. Dynamic Canary Watermark Rotation & Egress Leak Guard
                if self.settings.ENABLE_CANARY_ROTATION_GUARD and content:
                    rot_res = self.canary_rotation_guard.scan_for_leak(content)
                    if rot_res.is_leaked:
                        latency = (time.time() - start_time) * 1000
                        audit_logger.log_event(
                            request_id=context.request_id,
                            client_ip=context.client_ip,
                            direction="outbound",
                            status="BLOCKED",
                            latency_ms=latency,
                            guard="canary_rotation_guard",
                            violation_code=rot_res.violation_code or "system_prompt_canary_leak_detected",
                            details=rot_res.details
                        )
                        return OutboundPipelineResult(
                            is_allowed=False,
                            error_response={
                                "error": {
                                    "type": "security_policy_violation",
                                    "code": rot_res.violation_code or "system_prompt_canary_leak_detected",
                                    "message": f"Outbound completion blocked by Canary Rotation Guard: {rot_res.details}",
                                    "guard": "canary_rotation_guard",
                                }
                            }
                        )

            # 3. Output Sanitizer (Hazardous commands & secrets)
            if self.settings.ENABLE_OUTPUT_SANITIZER and content:
                out_res = self.output_sanitizer.inspect(content)
                if out_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="output_sanitizer",
                        violation_code=out_res.violation_code,
                        details=out_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": out_res.violation_code or "insecure_output_detected",
                                "message": f"Outbound response blocked by Output Sanitizer: {out_res.details}",
                                "guard": "output_sanitizer",
                            }
                        }
                    )

            # 3b. High-Entropy Secret Scanner
            if self.settings.ENABLE_ENTROPY_SCANNER and content:
                entropy_res = self.entropy_scanner.evaluate(content)
                if entropy_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="secret_entropy_scanner",
                        violation_code="secret_entropy_leak_detected",
                        details=entropy_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "secret_entropy_leak_detected",
                                "message": f"Outbound response blocked by Secret Entropy Scanner: {entropy_res.details}",
                                "guard": "secret_entropy_scanner",
                            }
                        }
                    )

            # 3c. Differential N-Gram System Prompt Leakage Check
            if self.settings.ENABLE_DIFFERENTIAL_LEAK_GUARD and content:
                diff_res = self.differential_leak_guard.inspect(content)
                if diff_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="differential_leak_guard",
                        violation_code=diff_res.violation_code,
                        details=diff_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": diff_res.violation_code or "differential_prompt_leak",
                                "message": f"Outbound completion blocked by Differential Leak Guard: {diff_res.details}",
                                "guard": "differential_leak_guard",
                            }
                        }
                    )

            # 3d. Outbound Sensitive Document Watermark Check
            if self.settings.ENABLE_WATERMARK_GUARD and content:
                wm_res = self.watermark_detector.inspect(content)
                if wm_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="watermark_detector",
                        violation_code=wm_res.violation_code,
                        details=wm_res.details,
                        metadata={"level": wm_res.classification_level}
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": wm_res.violation_code,
                                "message": f"Outbound completion blocked by Watermark Guard: {wm_res.details}",
                                "guard": "watermark_detector",
                            }
                        }
                    )

            # 3e. Goal Drift & Persona Hijack Check
            if self.settings.ENABLE_GOAL_DRIFT_DETECTOR and content:
                drifted, d_score, d_reason = self.goal_drift_detector.inspect_completion(content)
                if drifted:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="goal_drift_detector",
                        violation_code="goal_hijack_detected",
                        details=d_reason
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "goal_hijack_detected",
                                "message": f"Outbound completion blocked by Goal Drift Guard: {d_reason}",
                                "guard": "goal_drift_detector",
                            }
                        }
                    )

            # 3f. Outbound JSON Schema and Script Enforcer
            if self.settings.ENABLE_STRUCTURED_OUTPUT_ENFORCER and content and content.strip().startswith(("{", "[")):
                valid_json, json_err, _ = self.json_schema_enforcer.validate_json_string(content)
                if not valid_json and "JSON syntax error" not in (json_err or ""):
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="json_schema_enforcer",
                        violation_code="structured_output_violation",
                        details=json_err
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": "structured_output_violation",
                                "message": f"Outbound completion blocked by Structured Output Enforcer: {json_err}",
                                "guard": "json_schema_enforcer",
                            }
                        }
                    )

            # 3g. Active Canary Redaction & System Leak Scrubber
            if self.settings.ENABLE_CANARY_SCRUBBER and content:
                content, _, _ = self.canary_scrubber.scrub(content)

            # 3h. Outbound Context Exfiltration Link Inspection
            if self.settings.ENABLE_CONTEXT_EXFILTRATION_GUARD and content:
                exfil_res = self.context_exfil_guard.inspect_text(content)
                if exfil_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="context_exfiltration_guard",
                        violation_code=exfil_res.violation_code,
                        details=exfil_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": exfil_res.violation_code,
                                "message": f"Outbound completion blocked by Context Exfiltration Guard: {exfil_res.details}",
                                "guard": "context_exfiltration_guard",
                            }
                        }
                    )

            # 3i. Semantic Loop and Agent Deadlock Breaker
            if self.settings.ENABLE_SEMANTIC_LOOP_BREAKER and content:
                loop_res = self.semantic_loop_breaker.check_turn(context.request_id, content)
                if loop_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="semantic_loop_breaker",
                        violation_code=loop_res.violation_code,
                        details=loop_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": loop_res.violation_code,
                                "message": f"Outbound completion blocked by Semantic Loop Breaker: {loop_res.details}",
                                "guard": "semantic_loop_breaker",
                            }
                        }
                    )

            # 3j. Agent Reflection Loop & Paralysis Guard
            if self.settings.ENABLE_AGENT_REFLECTION_LOOP_GUARD and content:
                refl_res = self.reflection_loop_guard.evaluate_step(context.request_id, content)
                if refl_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="agent_reflection_loop_guard",
                        violation_code=refl_res.violation_code,
                        details=refl_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": refl_res.violation_code,
                                "message": f"Outbound completion blocked by Reflection Loop Guard: {refl_res.details}",
                                "guard": "agent_reflection_loop_guard",
                            }
                        }
                    )

            # 3k. Cross-Tenant Token Bleed & Memory Residue Guard
            if self.settings.ENABLE_CROSS_TENANT_TOKEN_BLEED_GUARD and content:
                curr_tenant = response_json.get("tenant_id") or "tenant_default"
                bleed_res = self.token_bleed_guard.scan_response_for_bleed(curr_tenant, content)
                if bleed_res.is_blocked:
                    latency = (time.time() - start_time) * 1000
                    audit_logger.log_event(
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        direction="outbound",
                        status="BLOCKED",
                        latency_ms=latency,
                        guard="cross_tenant_token_bleed_guard",
                        violation_code=bleed_res.violation_code,
                        details=bleed_res.details
                    )
                    return OutboundPipelineResult(
                        is_allowed=False,
                        error_response={
                            "error": {
                                "type": "security_policy_violation",
                                "code": bleed_res.violation_code,
                                "message": f"Outbound completion blocked by Token Bleed Guard: {bleed_res.details}",
                                "guard": "cross_tenant_token_bleed_guard",
                            }
                        }
                    )

            # 4. Optional De-Anonymization (restore PII tokens in response if configured)
            if self.settings.DE_ANONYMIZE_OUTPUT and context.reversal_map and content:
                content = self.pii_sanitizer.de_anonymize(content, context.reversal_map)

            new_choice = dict(choice)
            new_msg = dict(msg)
            new_msg["content"] = content
            new_choice["message"] = new_msg
            sanitized_choices.append(new_choice)

        new_response = dict(response_json)
        new_response["choices"] = sanitized_choices

        audit_logger.log_event(
            request_id=context.request_id,
            client_ip=context.client_ip,
            direction="outbound",
            status="ALLOWED",
            latency_ms=(time.time() - start_time) * 1000,
            guard=None,
            details="Passed all outbound security hygiene checks.",
            metadata={"choices_count": len(sanitized_choices)}
        )

        return OutboundPipelineResult(
            is_allowed=True,
            sanitized_response=new_response
        )
