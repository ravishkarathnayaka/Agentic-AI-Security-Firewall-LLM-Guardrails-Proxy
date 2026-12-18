# Phase 3: Configuration & Pipeline Integration (Commits 31 - 44)
$ErrorActionPreference = "Stop"
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-GitRetry {
    param([string[]]$GitArgs)
    for ($attempt = 1; $attempt -le 25; $attempt++) {
        while (Test-Path ".git/index.lock") { Start-Sleep -Milliseconds 150 }
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"; $out = & git @GitArgs 2>&1; $code = $LASTEXITCODE; $ErrorActionPreference = $prev
        if ($code -eq 0) { return }
        Start-Sleep -Milliseconds (150 * $attempt)
    }
    throw "Git command failed: git $($GitArgs -join ' ') -> $out"
}

function Do-Commit {
    param([string]$FilePath, [string]$Content, [string]$CommitDate, [string]$CommitMsg)
    $fullPath = [System.IO.Path]::GetFullPath($FilePath)
    $dir = [System.IO.Path]::GetDirectoryName($fullPath)
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    if ($null -ne $Content) {
        [System.IO.File]::WriteAllText($fullPath, $Content, $utf8NoBom)
    }
    Invoke-GitRetry @("add", $fullPath)
    $env:GIT_AUTHOR_DATE = $CommitDate
    $env:GIT_COMMITTER_DATE = $CommitDate
    Invoke-GitRetry @("commit", "-m", $CommitMsg)
    Write-Host "Committed: $CommitMsg ($CommitDate)"
}

# 31. Config for MCP Tool Shadowing & A2A Contract Attestation
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch31 = @'
    # v4.7 Autonomous Multi-Agent Mesh Governance & MCP Zero-Trust Runtime
    ENABLE_MCP_TOOL_SHADOWING_GUARD: bool = Field(
        default=True,
        description="Enable MCP tool shadowing and schema poisoning guard"
    )
    ENABLE_A2A_CONTRACT_ATTESTATION_GUARD: bool = Field(
        default=True,
        description="Enable Agent-to-Agent capability contract attestation guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-12-18 14:30:00 +0530" "feat(config): add settings for MCP tool shadowing and A2A contract attestation guards"

# 32. Test Config MCP & A2A
$test32 = @'
from proxy.config import get_settings


def test_v47_mcp_and_a2a_settings():
    settings = get_settings()
    assert settings.ENABLE_MCP_TOOL_SHADOWING_GUARD is True
    assert settings.ENABLE_A2A_CONTRACT_ATTESTATION_GUARD is True
'@
Do-Commit "tests/test_config_v47_mcp_a2a.py" $test32 "2026-12-18 14:37:00 +0530" "test(config): verify settings for MCP tool shadowing and A2A contract guards"

# 33. Config for Memory TTL GC & KV-Cache Timing Shield
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch33 = @'
    ENABLE_AGENT_MEMORY_TTL_GC_GUARD: bool = Field(
        default=True,
        description="Enable agent episodic memory TTL and garbage collection guard"
    )
    ENABLE_PROMPT_CACHE_TIMING_SHIELD_GUARD: bool = Field(
        default=True,
        description="Enable prompt KV-cache timing side-channel shield guard"
    )
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-12-18 14:44:00 +0530" "feat(config): add settings for episodic memory TTL GC and KV-cache timing shield"

# 34. Test Config Memory GC & KV-Cache
$test34 = @'
from proxy.config import get_settings


def test_v47_memory_gc_and_kv_cache_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_MEMORY_TTL_GC_GUARD is True
    assert settings.ENABLE_PROMPT_CACHE_TIMING_SHIELD_GUARD is True
'@
Do-Commit "tests/test_config_v47_memory_cache.py" $test34 "2026-12-18 14:51:00 +0530" "test(config): verify settings for memory TTL GC and KV-cache timing shield"

# 35. Config for Chroot, OAuth Scope & SSRF DNS Rebinding
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch35 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch35)
Do-Commit "proxy/config.py" $cfg "2026-12-18 14:58:00 +0530" "feat(config): add settings for filesystem chroot, OAuth scope attenuation, and SSRF guard"

# 36. Test Config Chroot, OAuth & SSRF
$test36 = @'
from proxy.config import get_settings


def test_v47_chroot_oauth_ssrf_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_FILESYSTEM_CHROOT_GUARD is True
    assert settings.ENABLE_OAUTH_TOKEN_SCOPE_DOWNGRADE_GUARD is True
    assert settings.ENABLE_EGRESS_SSRF_DNS_REBINDING_GUARD is True
'@
Do-Commit "tests/test_config_v47_chroot_oauth_ssrf.py" $test36 "2026-12-18 15:05:00 +0530" "test(config): verify settings for chroot, OAuth scope attenuation, and SSRF guard"

# 37. Config for Tool Output Firewall, Citation Grounding, Reasoning & Provenance
$cfg = [System.IO.File]::ReadAllText("proxy/config.py", [System.Text.Encoding]::UTF8)
$patch37 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch37)
Do-Commit "proxy/config.py" $cfg "2026-12-18 15:12:00 +0530" "feat(config): expose tool firewall, citation grounding, embedding, reasoning, and provenance settings"

# 38. Test Config Tool Firewall, Citation, Embedding, Reasoning & Provenance
$test38 = @'
from proxy.config import get_settings


def test_v47_output_and_provenance_settings():
    settings = get_settings()
    assert settings.ENABLE_STRUCTURED_TOOL_OUTPUT_FIREWALL_GUARD is True
    assert settings.ENABLE_RAG_CITATION_GROUNDING_GUARD is True
    assert settings.ENABLE_EMBEDDING_SPACE_OUTLIER_GUARD is True
    assert settings.ENABLE_REASONING_BUDGET_GOVERNOR_GUARD is True
    assert settings.ENABLE_CRYPTOGRAPHIC_PROVENANCE_WATERMARK_GUARD is True
'@
Do-Commit "tests/test_config_v47_output_provenance.py" $test38 "2026-12-18 15:19:00 +0530" "test(config): verify tool firewall, citation grounding, reasoning, and provenance settings"

# 39. Register v4.7 Guards in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.quantum_signature_rotation_guard import QuantumSignatureRotationGuard", $v47_imports)

$v47_inits = @'
        # v4.7 Autonomous Multi-Agent Mesh Governance & MCP Zero-Trust Runtime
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
'@
$pipe = $pipe.Replace("        self.quantum_rotation_guard = QuantumSignatureRotationGuard()", $v47_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 15:26:00 +0530" "feat(pipeline): register v4.7 MCP zero-trust and A2A mesh guards in SecurityPipeline"

# 40. Inbound Stage: MCP Tool Shadowing & A2A Contract Attestation
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_stage_1 = @'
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

        # v4.6 Quantum-Resilient Signature Key Rotation Guard
'@
$pipe = $pipe.Replace("        # v4.6 Quantum-Resilient Signature Key Rotation Guard", $v47_stage_1)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 15:33:00 +0530" "feat(pipeline): integrate MCP tool shadowing and A2A contract attestation into inbound stage"

# 41. Inbound Stage: Memory TTL GC & KV-Cache Timing Shield
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_stage_2 = @'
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

        # v4.6 Quantum-Resilient Signature Key Rotation Guard
'@
$pipe = $pipe.Replace("        # v4.6 Quantum-Resilient Signature Key Rotation Guard", $v47_stage_2)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 15:40:00 +0530" "feat(pipeline): integrate episodic memory TTL GC and KV-cache timing shield into inbound stage"

# 42. Inbound Stage: Filesystem Chroot, OAuth Scope Attenuation & SSRF DNS Rebinding
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_stage_3 = @'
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

        # v4.6 Quantum-Resilient Signature Key Rotation Guard
'@
$pipe = $pipe.Replace("        # v4.6 Quantum-Resilient Signature Key Rotation Guard", $v47_stage_3)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 15:47:00 +0530" "feat(pipeline): integrate chroot jail, OAuth scope attenuation, and SSRF guard into inbound stage"

# 43. Inbound Stage: Tool Output Firewall, Embedding Outlier & Reasoning Budget
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_stage_4 = @'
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
'@
$pipe = $pipe.Replace("        # v4.6 Quantum-Resilient Signature Key Rotation Guard", $v47_stage_4)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 15:54:00 +0530" "feat(pipeline): integrate tool output firewall, embedding outlier, and reasoning budget guards"

# 44. Outbound Stage: RAG Citation Grounding & Cryptographic Provenance Watermark
$pipe = [System.IO.File]::ReadAllText("proxy/pipeline.py", [System.Text.Encoding]::UTF8)
$v47_stage_out = @'
            # v4.7 RAG Citation Grounding & Cryptographic Provenance Watermark
            if getattr(self.settings, "ENABLE_RAG_CITATION_GROUNDING_GUARD", True) and content and "retrieved_citation_ids" in response_data:
                cit_res = self.rag_citation_grounding_guard.verify_citations(content, response_data.get("retrieved_citation_ids", []))
                if cit_res.is_blocked:
                    return OutboundPipelineResult(is_allowed=False, error_response={"error": {"type": "security_policy_violation", "code": cit_res.violation_code or "fabricated_citation", "message": f"Citation grounding failed: {cit_res.details}", "guard": "rag_citation_grounding_guard"}})

            if getattr(self.settings, "ENABLE_CRYPTOGRAPHIC_PROVENANCE_WATERMARK_GUARD", True) and content:
                response_data["provenance_watermark"] = self.provenance_watermark_guard.generate_watermark(context.request_id, content)

            # v4.6 Structured Egress DLP Redaction Guard
'@
$pipe = $pipe.Replace("            # v4.6 Structured Egress DLP Redaction Guard", $v47_stage_out)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-18 16:01:00 +0530" "feat(pipeline): integrate RAG citation grounding and provenance watermarking into outbound stage"

Write-Host "Phase 3 Complete (Commits 31-44)"
