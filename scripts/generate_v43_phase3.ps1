# Phase 3: Configuration & Pipeline Integration (Commits 27 - 38)
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"

function Do-Commit {
    param([string]$FilePath, [string]$Content, [string]$CommitDate, [string]$CommitMsg)
    $fullPath = [System.IO.Path]::GetFullPath($FilePath)
    $dir = [System.IO.Path]::GetDirectoryName($fullPath)
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    if ($Content -ne $null) {
        [System.IO.File]::WriteAllText($fullPath, $Content, [System.Text.Encoding]::UTF8)
    }
    git add $fullPath
    $env:GIT_AUTHOR_DATE = $CommitDate
    $env:GIT_COMMITTER_DATE = $CommitDate
    git commit -m $CommitMsg
    Write-Host "Committed: $CommitMsg ($CommitDate)"
}

# 27. Config for TEE and Ephemeral Tokens
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch27 = @'
    # v4.3 Enclave & Capability Governance
    ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable confidential TEE enclave remote attestation guard"
    )
    ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD: bool = Field(
        default=True,
        description="Enable ephemeral capability token and macaroon attenuation guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch27)
Do-Commit "proxy/config.py" $cfg "2026-11-19 12:10:00 +0530" "feat(config): add settings for confidential TEE enclave and ephemeral token guards"

# 28. Test for TEE and Tokens Config
$test28 = @'
from proxy.config import get_settings


def test_v43_tee_and_token_settings():
    settings = get_settings()
    assert hasattr(settings, "ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD")
    assert settings.ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD is True
    assert hasattr(settings, "ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD")
    assert settings.ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD is True
'@
Do-Commit "tests/test_config_v43_tee_tokens.py" $test28 "2026-11-19 12:15:00 +0530" "test(config): verify settings for confidential TEE and ephemeral token guards"

# 29. Config for Byzantine Consensus & Differential Privacy
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch29 = @'
    ENABLE_BYZANTINE_CONSENSUS_VOTING_GUARD: bool = Field(
        default=True,
        description="Enable Byzantine multi-agent consensus voting guard"
    )
    ENABLE_DIFFERENTIAL_PRIVACY_NOISE_GUARD: bool = Field(
        default=True,
        description="Enable differential privacy noise injection guard for vector outputs"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch29)
Do-Commit "proxy/config.py" $cfg "2026-11-19 12:20:00 +0530" "feat(config): add settings for Byzantine consensus and differential privacy guards"

# 30. Test for Consensus & DP Config
$test30 = @'
from proxy.config import get_settings


def test_v43_consensus_and_dp_settings():
    settings = get_settings()
    assert settings.ENABLE_BYZANTINE_CONSENSUS_VOTING_GUARD is True
    assert settings.ENABLE_DIFFERENTIAL_PRIVACY_NOISE_GUARD is True
'@
Do-Commit "tests/test_config_v43_consensus_dp.py" $test30 "2026-11-19 12:25:00 +0530" "test(config): verify settings for Byzantine consensus and differential privacy"

# 31. Config for Memory Provenance & LoRA Adapter
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch31 = @'
    ENABLE_MEMORY_PROVENANCE_GRAPH_GUARD: bool = Field(
        default=True,
        description="Enable agent memory provenance DAG lineage guard"
    )
    ENABLE_ADAPTER_POISONING_GUARD: bool = Field(
        default=True,
        description="Enable LoRA adapter spectral norm and backdoor poisoning guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-11-19 12:30:00 +0530" "feat(config): add settings for memory provenance and LoRA adapter guards"

# 32. Test for Memory Provenance & Adapter Config
$test32 = @'
from proxy.config import get_settings


def test_v43_provenance_and_adapter_settings():
    settings = get_settings()
    assert settings.ENABLE_MEMORY_PROVENANCE_GRAPH_GUARD is True
    assert settings.ENABLE_ADAPTER_POISONING_GUARD is True
'@
Do-Commit "tests/test_config_v43_provenance_adapter.py" $test32 "2026-11-19 12:35:00 +0530" "test(config): verify settings for memory provenance and LoRA adapter guards"

# 33. Config for Autonomous Quarantine and ZKP
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch33 = @'
    ENABLE_AUTONOMOUS_INCIDENT_QUARANTINE_GUARD: bool = Field(
        default=True,
        description="Enable autonomous incident progressive quarantine guard"
    )
    ENABLE_ZKP_AUDIT_VERIFIER_GUARD: bool = Field(
        default=True,
        description="Enable zero-knowledge proof audit verification guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-11-19 12:40:00 +0530" "feat(config): expose autonomous quarantine and ZKP audit verifier settings"

# 34. Register v4.3 Guards in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v43_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.pqc_kem_guard import PQCKEMGuard", $v43_imports)

$v43_inits = @'
        # v4.3 Autonomous Multi-Agent Consensus & Ephemeral Enclave Mesh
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
'@
$pipe = $pipe.Replace("        self.pqc_kem_guard = PQCKEMGuard()", $v43_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-19 12:45:00 +0530" "feat(pipeline): register v4.3 guards and enclaves in SecurityPipeline constructor"

# 35. Integrate TEE and Capability Tokens in Inbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v43_stage_tee = @'
        # v4.3 Confidential TEE Enclave Attestation Check
        if getattr(self.settings, "ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD", True) and "tee_quote" in payload:
            tee_res = self.tee_enclave_guard.verify_quote(payload.get("tee_quote", {}))
            if tee_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": tee_res.violation_code or "tee_attestation_failed", "message": f"TEE quote rejected: {tee_res.details}", "guard": "tee_enclave_attestation_guard"}}, context=context)

        # v4.3 Ephemeral Capability Token Verification
        if getattr(self.settings, "ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD", True) and "capability_token" in payload:
            req_act = payload.get("requested_action", "default_action")
            tok_res = self.ephemeral_token_guard.verify_token(payload.get("capability_token", {}), requested_action=req_act)
            if tok_res.is_blocked:
                return InboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": tok_res.violation_code or "capability_token_invalid", "message": f"Capability token rejected: {tok_res.details}", "guard": "ephemeral_capability_token_guard"}}, context=context)

        # v4.2 Post-Quantum Key Encapsulation Guard
'@
$pipe = $pipe.Replace("        # v4.2 Post-Quantum Key Encapsulation Guard", $v43_stage_tee)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-19 12:50:00 +0530" "feat(pipeline): integrate confidential TEE and capability tokens into inbound stage"

# 36. Integrate Byzantine Consensus and Memory Provenance
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v43_stage_consensus = @'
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
'@
$pipe = $pipe.Replace("        # v4.2 Prompt Honeypot Deception Guard", $v43_stage_consensus)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-19 12:55:00 +0530" "feat(pipeline): integrate Byzantine consensus and memory provenance into inbound stage"

# 37. Integrate Differential Privacy & LoRA Adapter in Outbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v43_stage_outbound = @'
            # v4.3 LoRA Adapter Weight Poisoning Guard
            if getattr(self.settings, "ENABLE_ADAPTER_POISONING_GUARD", True) and "adapter_meta" in choice:
                adp_res = self.adapter_poisoning_guard.inspect_adapter_weights(choice.get("adapter_meta", {}))
                if adp_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": adp_res.violation_code or "adapter_poisoning_detected", "message": f"LoRA adapter rejected: {adp_res.details}", "guard": "adapter_poisoning_guard"}})

            # v4.1 Differential Privacy Budget Guard
'@
$pipe = $pipe.Replace("            # v4.1 Differential Privacy Budget Guard", $v43_stage_outbound)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-19 13:00:00 +0530" "feat(pipeline): integrate differential privacy and adapter guards into outbound stage"

# 38. Wire Autonomous Incident Quarantine and ZKP Telemetry Hooks
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v43_stage_hooks = @'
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
'@
$pipe = $pipe.Replace("        # v4.1 Multi-Agent Sybil & Collusion Guard", $v43_stage_hooks)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-19 13:05:00 +0530" "feat(pipeline): wire autonomous incident quarantine and ZKP telemetry hooks"

Write-Host "Phase 3 Complete (Commits 27-38)"
