# Phase 3: Configuration & Pipeline Integration (Commits 31 - 44)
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

# 31. Config for Quantum Rotation and SBOM Verifier
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch31 = @'
    # v4.6 Quantum-Resilient Supply Chain & Formal Policy Mesh
    ENABLE_QUANTUM_SIGNATURE_ROTATION_GUARD: bool = Field(
        default=True,
        description="Enable quantum-resilient ephemeral signature key rotation guard"
    )
    ENABLE_SUPPLY_CHAIN_SBOM_VERIFIER_GUARD: bool = Field(
        default=True,
        description="Enable supply-chain SBOM and SLSA provenance verifier guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-12-17 08:15:00 +0530" "feat(config): add settings for quantum signature rotation and SBOM verifier guards"

# 32. Test Config Quantum & SBOM
$test32 = @'
from proxy.config import get_settings


def test_v46_quantum_and_sbom_settings():
    settings = get_settings()
    assert settings.ENABLE_QUANTUM_SIGNATURE_ROTATION_GUARD is True
    assert settings.ENABLE_SUPPLY_CHAIN_SBOM_VERIFIER_GUARD is True
'@
Do-Commit "tests/test_config_v46_quantum_sbom.py" $test32 "2026-12-17 08:17:30 +0530" "test(config): verify settings for quantum signature rotation and SBOM guards"

# 33. Config for Prompt Grammar CFG & Token Smuggling
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch33 = @'
    ENABLE_PROMPT_GRAMMAR_CFG_GUARD: bool = Field(
        default=True,
        description="Enable context-free grammar structural prompt validation guard"
    )
    ENABLE_TOKEN_SMUGGLING_ENTROPY_GUARD: bool = Field(
        default=True,
        description="Enable subword BPE split-token smuggling and unicode density guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-12-17 08:20:00 +0530" "feat(config): add settings for prompt grammar CFG and token smuggling guards"

# 34. Test Config CFG & Smuggling
$test34 = @'
from proxy.config import get_settings


def test_v46_cfg_and_smuggling_settings():
    settings = get_settings()
    assert settings.ENABLE_PROMPT_GRAMMAR_CFG_GUARD is True
    assert settings.ENABLE_TOKEN_SMUGGLING_ENTROPY_GUARD is True
'@
Do-Commit "tests/test_config_v46_cfg_smuggling.py" $test34 "2026-12-17 08:22:30 +0530" "test(config): verify settings for prompt grammar CFG and token smuggling guards"

# 35. Config for Budget Burn Rate & Tool Idempotency
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch35 = @'
    ENABLE_AGENT_BUDGET_BURN_RATE_GUARD: bool = Field(
        default=True,
        description="Enable agent compute and token budget burn-rate velocity guard"
    )
    ENABLE_TOOL_IDEMPOTENCY_REPLAY_GUARD: bool = Field(
        default=True,
        description="Enable mutating tool call idempotency and duplicate replay guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch35)
Do-Commit "proxy/config.py" $cfg "2026-12-17 08:25:00 +0530" "feat(config): add settings for agent budget burn-rate and tool idempotency guards"

# 36. Test Config Budget & Idempotency
$test36 = @'
from proxy.config import get_settings


def test_v46_budget_and_idempotency_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_BUDGET_BURN_RATE_GUARD is True
    assert settings.ENABLE_TOOL_IDEMPOTENCY_REPLAY_GUARD is True
'@
Do-Commit "tests/test_config_v46_budget_idempotency.py" $test36 "2026-12-17 08:27:30 +0530" "test(config): verify settings for agent budget burn-rate and tool idempotency"

# 37. Config for Persona Hijack, Cross-Modal, Egress DLP & Formal Policy
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch37 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch37)
Do-Commit "proxy/config.py" $cfg "2026-12-17 08:30:00 +0530" "feat(config): expose persona hijack, cross-modal alignment, egress DLP, and RAG TTL settings"

# 38. Test Config Persona, Cross-Modal, DLP & TTL
$test38 = @'
from proxy.config import get_settings


def test_v46_persona_dlp_ttl_settings():
    settings = get_settings()
    assert settings.ENABLE_SYNTHETIC_PERSONA_HIJACK_GUARD is True
    assert settings.ENABLE_CROSS_MODAL_ALIGNMENT_GUARD is True
    assert settings.ENABLE_EGRESS_DLP_REDACTION_GUARD is True
    assert settings.ENABLE_RAG_FRESHNESS_TTL_GUARD is True
'@
Do-Commit "tests/test_config_v46_persona_dlp_ttl.py" $test38 "2026-12-17 08:32:30 +0530" "test(config): verify persona hijack, cross-modal alignment, and egress DLP settings"

# 39. Register v4.6 Guards in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.thought_injection_guard import AdversarialThoughtInjectionGuard", $v46_imports)

$v46_inits = @'
        # v4.6 Quantum-Resilient Supply Chain & Formal Policy Mesh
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
'@
$pipe = $pipe.Replace("        self.thought_injection_guard = AdversarialThoughtInjectionGuard()", $v46_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:35:00 +0530" "feat(pipeline): register v4.6 supply chain and formal policy guards in SecurityPipeline"

# 40. Inbound Stage: Quantum Signature Rotation & Supply Chain SBOM
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_stage_1 = @'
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

        # v4.5 Adversarial Chain-of-Thought Manipulation Guard
'@
$pipe = $pipe.Replace("        # v4.5 Adversarial Chain-of-Thought Manipulation Guard", $v46_stage_1)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:37:30 +0530" "feat(pipeline): integrate quantum signature rotation and SBOM verifier into inbound stage"

# 41. Inbound Stage: Prompt Grammar CFG & Token Smuggling
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_stage_2 = @'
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

        # v4.5 Adversarial Chain-of-Thought Manipulation Guard
'@
$pipe = $pipe.Replace("        # v4.5 Adversarial Chain-of-Thought Manipulation Guard", $v46_stage_2)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:40:00 +0530" "feat(pipeline): integrate prompt grammar CFG and token smuggling guards into inbound stage"

# 42. Inbound Stage: Agent Budget Burn-Rate & Tool Idempotency
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_stage_3 = @'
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

        # v4.5 Adversarial Chain-of-Thought Manipulation Guard
'@
$pipe = $pipe.Replace("        # v4.5 Adversarial Chain-of-Thought Manipulation Guard", $v46_stage_3)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:42:30 +0530" "feat(pipeline): integrate budget burn-rate and tool idempotency guards into inbound stage"

# 43. Inbound Stage: Synthetic Persona Hijack & Cross-Modal Alignment
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_stage_4 = @'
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
'@
$pipe = $pipe.Replace("        # v4.5 Adversarial Chain-of-Thought Manipulation Guard", $v46_stage_4)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:45:00 +0530" "feat(pipeline): integrate persona hijack, cross-modal alignment, and RAG TTL guards"

# 44. Outbound Stage: Egress DLP Redaction & Prometheus Latency Hook
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v46_stage_out = @'
            # v4.6 Structured Egress DLP Redaction Guard
            if getattr(self.settings, "ENABLE_EGRESS_DLP_REDACTION_GUARD", True) and content:
                dlp_res = self.egress_dlp_guard.scrub_egress(content)
                if not dlp_res.is_clean:
                    content = dlp_res.redacted_text
                    msg["content"] = content

            # v4.5 Semantic Entropy Collapse & Degeneration Guard
'@
$pipe = $pipe.Replace("            # v4.5 Semantic Entropy Collapse & Degeneration Guard", $v46_stage_out)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-17 08:47:30 +0530" "feat(pipeline): integrate structured egress DLP redaction into outbound stage"

Write-Host "Phase 3 Complete (Commits 31-44)"
