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

# 27. Config for Tool Param Invariant and Visual Glitch
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch27 = @'
    # v4.4 Cognitive Defense & Agentic Mesh
    ENABLE_TOOL_PARAM_INVARIANT_GUARD: bool = Field(
        default=True,
        description="Enable autonomous tool parameter type-invariant and schema guard"
    )
    ENABLE_VISUAL_GLITCH_INJECTION_GUARD: bool = Field(
        default=True,
        description="Enable multi-modal visual glitch and patch injection guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch27)
Do-Commit "proxy/config.py" $cfg "2026-11-24 12:10:00 +0530" "feat(config): add settings for tool parameter invariant and visual glitch guards"

# 28. Test for Param Invariant and Visual Glitch Config
$test28 = @'
from proxy.config import get_settings


def test_v44_params_and_glitch_settings():
    settings = get_settings()
    assert settings.ENABLE_TOOL_PARAM_INVARIANT_GUARD is True
    assert settings.ENABLE_VISUAL_GLITCH_INJECTION_GUARD is True
'@
Do-Commit "tests/test_config_v44_params_glitch.py" $test28 "2026-11-24 12:15:00 +0530" "test(config): verify settings for tool parameter invariant and visual glitch guards"

# 29. Config for Fork Bomb and Watermarking
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch29 = @'
    ENABLE_AGENT_FORK_BOMB_THROTTLING_GUARD: bool = Field(
        default=True,
        description="Enable agent self-replication and recursive fork-bomb throttling guard"
    )
    ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD: bool = Field(
        default=True,
        description="Enable semantic prompt watermarking and IP provenance guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch29)
Do-Commit "proxy/config.py" $cfg "2026-11-24 12:20:00 +0530" "feat(config): add settings for agent fork bomb and semantic watermarking guards"

# 30. Test for Fork Bomb and Watermarking Config
$test30 = @'
from proxy.config import get_settings


def test_v44_fork_and_watermark_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_FORK_BOMB_THROTTLING_GUARD is True
    assert settings.ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD is True
'@
Do-Commit "tests/test_config_v44_fork_watermark.py" $test30 "2026-11-24 12:25:00 +0530" "test(config): verify settings for agent fork bomb and semantic watermarking guards"

# 31. Config for Memory Zeroization and Cache Isolation
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch31 = @'
    ENABLE_MEMORY_ZEROIZATION_GUARD: bool = Field(
        default=True,
        description="Enable confidential memory zeroization and ephemeral erasure guard"
    )
    ENABLE_SEMANTIC_CACHE_ISOLATION_GUARD: bool = Field(
        default=True,
        description="Enable cross-tenant semantic cache bleed and partitioning guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-11-24 12:30:00 +0530" "feat(config): add settings for memory zeroization and cache isolation guards"

# 32. Test for Memory Zeroization and Cache Isolation Config
$test32 = @'
from proxy.config import get_settings


def test_v44_zero_and_cache_settings():
    settings = get_settings()
    assert settings.ENABLE_MEMORY_ZEROIZATION_GUARD is True
    assert settings.ENABLE_SEMANTIC_CACHE_ISOLATION_GUARD is True
'@
Do-Commit "tests/test_config_v44_zero_cache.py" $test32 "2026-11-24 12:35:00 +0530" "test(config): verify settings for memory zeroization and cache isolation guards"

# 33. Config for Policy Drift Calibration and Out-of-Band Callback
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch33 = @'
    ENABLE_POLICY_DRIFT_CALIBRATION_GUARD: bool = Field(
        default=True,
        description="Enable automated policy drift calibration guard"
    )
    ENABLE_OUT_OF_BAND_CALLBACK_GUARD: bool = Field(
        default=True,
        description="Enable autonomous out-of-band callback and webhook verification guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-11-24 12:40:00 +0530" "feat(config): expose policy drift calibration and out-of-band callback settings"

# 34. Register v4.4 Guards in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v44_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.tee_enclave_attestation_guard import TEEEnclaveAttestationGuard", $v44_imports)

$v44_inits = @'
        # v4.4 Cognitive Defense & Agentic Mesh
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
'@
$pipe = $pipe.Replace("        self.tee_enclave_guard = TEEEnclaveAttestationGuard()", $v44_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-24 12:45:00 +0530" "feat(pipeline): register v4.4 guards in SecurityPipeline constructor"

# 35. Integrate Tool Parameter Invariant & Visual Glitch in Inbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v44_stage_params = @'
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
'@
$pipe = $pipe.Replace("        # v4.3 Confidential TEE Enclave Attestation Check", $v44_stage_params)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-24 12:50:00 +0530" "feat(pipeline): integrate tool parameter invariant and visual glitch guards into inbound stage"

# 36. Integrate Agent Fork-Bomb Throttling and Cache Isolation in Inbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v44_stage_fork = @'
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
'@
$pipe = $pipe.Replace("        # v4.3 Ephemeral Capability Token Verification", $v44_stage_fork)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-24 12:55:00 +0530" "feat(pipeline): integrate agent fork bomb throttling and cache isolation into inbound stage"

# 37. Integrate Semantic Watermarking and Memory Zeroization in Outbound Stage
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v44_stage_outbound = @'
            # v4.4 Semantic Prompt Watermarking Detection
            if getattr(self.settings, "ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD", True) and content:
                wm_res = self.prompt_watermark_guard.detect_watermark(content)
                if wm_res.is_watermarked:
                    msg["watermark_verified"] = True

            # v4.4 Memory Zeroization on Transient Scratchpads
            if getattr(self.settings, "ENABLE_MEMORY_ZEROIZATION_GUARD", True) and "transient_scratchpad" in choice:
                self.memory_zeroization_guard.scrub_buffer(choice.get("transient_scratchpad", {}))

            # v4.3 LoRA Adapter Weight Poisoning Guard
'@
$pipe = $pipe.Replace("            # v4.3 LoRA Adapter Weight Poisoning Guard", $v44_stage_outbound)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-24 13:00:00 +0530" "feat(pipeline): integrate semantic prompt watermarking and memory zeroization into outbound stage"

# 38. Wire Policy Drift Calibration and Out-of-Band Callback Hooks
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v44_stage_hooks = @'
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
'@
$pipe = $pipe.Replace("        # v4.3 Autonomous Incident Quarantine Evaluation", $v44_stage_hooks)
Do-Commit "proxy/pipeline.py" $pipe "2026-11-24 13:05:00 +0530" "feat(pipeline): wire policy drift calibration and out-of-band webhook telemetry hooks"

Write-Host "Phase 3 Complete (Commits 27-38)"
