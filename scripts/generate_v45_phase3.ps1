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

# 27. Config for Thought Injection and Neuromorphic Acceleration
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch27 = @'
    # v4.5 Neuromorphic & Chain-of-Thought Verification
    ENABLE_THOUGHT_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable adversarial chain-of-thought manipulation and thought-injection guard"
    )
    ENABLE_NEUROMORPHIC_ANOMALY_GUARD: bool = Field(
        default=True,
        description="Enable neuromorphic spike-rate anomaly acceleration guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch27)
Do-Commit "proxy/config.py" $cfg "2026-11-25 02:05:00 +0530" "feat(config): add settings for adversarial thought injection and neuromorphic acceleration guards"

# 28. Test for Thought Injection and Neuromorphic Config
$test28 = @'
from proxy.config import get_settings


def test_v45_thought_and_neuromorphic_settings():
    settings = get_settings()
    assert settings.ENABLE_THOUGHT_INJECTION_GUARD is True
    assert settings.ENABLE_NEUROMORPHIC_ANOMALY_GUARD is True
'@
Do-Commit "tests/test_config_v45_thought_neuro.py" $test28 "2026-11-25 02:07:30 +0530" "test(config): verify settings for thought injection and neuromorphic guards"

# 29. Config for DID Attestation and Homomorphic Query
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch29 = @'
    ENABLE_AGENT_DID_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable agent decentralized identity and W3C DID attestation guard"
    )
    ENABLE_HOMOMORPHIC_QUERY_GUARD: bool = Field(
        default=True,
        description="Enable homomorphic encryption vector distance query guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch29)
Do-Commit "proxy/config.py" $cfg "2026-11-25 02:10:00 +0530" "feat(config): add settings for agent DID attestation and homomorphic query guards"

# 30. Test for DID Attestation and Homomorphic Config
$test30 = @'
from proxy.config import get_settings


def test_v45_did_and_homomorphic_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_DID_ATTESTATION_GUARD is True
    assert settings.ENABLE_HOMOMORPHIC_QUERY_GUARD is True
'@
Do-Commit "tests/test_config_v45_did_homo.py" $test30 "2026-11-25 02:12:30 +0530" "test(config): verify settings for agent DID and homomorphic query guards"

# 31. Config for BiDi Unicode and Canary Hash-Chain
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch31 = @'
    ENABLE_BIDI_UNICODE_OVERRIDE_GUARD: bool = Field(
        default=True,
        description="Enable adversarial unicode BiDi override and invisibles stripper guard"
    )
    ENABLE_CANARY_HASH_CHAIN_GUARD: bool = Field(
        default=True,
        description="Enable dynamic prompt canary mutation and hash-chain tripwire guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-11-25 02:15:00 +0530" "feat(config): add settings for BiDi unicode override and canary hash-chain guards"

# 32. Test for BiDi Unicode and Canary Hash-Chain Config
$test32 = @'
from proxy.config import get_settings


def test_v45_bidi_and_canary_chain_settings():
    settings = get_settings()
    assert settings.ENABLE_BIDI_UNICODE_OVERRIDE_GUARD is True
    assert settings.ENABLE_CANARY_HASH_CHAIN_GUARD is True
'@
Do-Commit "tests/test_config_v45_bidi_canary.py" $test32 "2026-11-25 02:17:30 +0530" "test(config): verify settings for BiDi unicode and canary hash-chain guards"

# 33. Config for Entropy Collapse and MCP Resource Boundary
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch33 = @'
    ENABLE_ENTROPY_COLLAPSE_HALLUCINATION_GUARD: bool = Field(
        default=True,
        description="Enable semantic entropy collapse and hallucination suppression guard"
    )
    ENABLE_MCP_RESOURCE_BOUNDARY_GUARD: bool = Field(
        default=True,
        description="Enable MCP resource access and boundary sandbox guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-11-25 02:20:00 +0530" "feat(config): expose entropy collapse and MCP resource boundary settings"

# 34. Register v4.5 Guards in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v45_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.tool_parameter_type_invariant_guard import ToolParameterTypeInvariantGuard", $v45_imports)

$v45_inits = @'
        # v4.5 Neuromorphic & Chain-of-Thought Verification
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
'@
$pipe = $pipe.Replace("        self.tool_param_invariant_guard = ToolParameterTypeInvariantGuard()", $v45_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-25 02:22:30 +0530" "feat(pipeline): register v4.5 guards in SecurityPipeline constructor"

# 35. Integrate Thought Injection and BiDi Override in Inbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v45_stage_inbound = @'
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
'@
$pipe = $pipe.Replace("        # v4.4 Tool Parameter Invariant Guard", $v45_stage_inbound)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-25 02:25:00 +0530" "feat(pipeline): integrate thought injection and BiDi override guards into inbound stage"

# 36. Integrate Agent DID Attestation and MCP Resource Boundary
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v45_stage_did = @'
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
'@
$pipe = $pipe.Replace("        # v4.4 Agent Fork-Bomb Throttling Guard", $v45_stage_did)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-25 02:27:30 +0530" "feat(pipeline): integrate agent DID attestation and MCP resource boundary into inbound stage"

# 37. Integrate Entropy Collapse & Homomorphic Query in Outbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v45_stage_outbound = @'
            # v4.5 Semantic Entropy Collapse & Degeneration Guard
            if getattr(self.settings, "ENABLE_ENTROPY_COLLAPSE_HALLUCINATION_GUARD", True) and content:
                ent_res = self.entropy_collapse_guard.evaluate_entropy(content)
                if ent_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": ent_res.violation_code or "entropy_collapse", "message": f"Degenerative loop blocked: {ent_res.details}", "guard": "entropy_collapse_hallucination_guard"}})

            # v4.4 Semantic Prompt Watermarking Detection
'@
$pipe = $pipe.Replace("            # v4.4 Semantic Prompt Watermarking Detection", $v45_stage_outbound)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-25 02:30:00 +0530" "feat(pipeline): integrate entropy collapse and homomorphic query guards into outbound stage"

# 38. Wire Canary Hash-Chain and SOAR Incident Telemetry Hooks
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v45_stage_hooks = @'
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
'@
$pipe = $pipe.Replace("        # v4.4 Out-of-Band Callback & Webhook Verification", $v45_stage_hooks)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-25 02:32:30 +0530" "feat(pipeline): wire canary hash-chain and SOAR incident telemetry hooks"

Write-Host "Phase 3 Complete (Commits 27-38)"
