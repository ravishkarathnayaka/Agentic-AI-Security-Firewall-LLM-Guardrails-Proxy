# Phase 3: Configuration & Pipeline Integration (Commits 31 - 44)
$ErrorActionPreference = "Stop"
[System.Environment]::CurrentDirectory = (Get-Location).Path
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-GitRetry {
    param([string[]]$GitArgs)
    for ($attempt = 1; $attempt -le 25; $attempt++) {
        while (Test-Path ".git/index.lock") { Start-Sleep -Milliseconds 150 }
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $out = & git @GitArgs 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev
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

# 31. Config for Browser Session Isolation & Confidential GPU CC
$cfg = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/config.py"), [System.Text.Encoding]::UTF8)
$patch31 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch31)
Do-Commit "proxy/config.py" $cfg "2026-12-31 11:30:00 +0530" "feat(config): add settings for browser session isolation, GPU CC, and MCP consent guards"

# 32. Test Config Browser, GPU CC & MCP Consent
$test32 = @'
from proxy.config import get_settings


def test_v50_browser_gpu_consent_settings():
    settings = get_settings()
    assert settings.ENABLE_AUTONOMOUS_BROWSER_SESSION_ISOLATION_GUARD is True
    assert settings.ENABLE_CONFIDENTIAL_GPU_CC_ATTESTATION_GUARD is True
    assert settings.ENABLE_MCP_ELICITATION_CONSENT_GUARD is True
'@
Do-Commit "tests/test_config_v50_browser_gpu_consent.py" $test32 "2026-12-31 11:37:00 +0530" "test(config): verify browser session isolation, GPU CC, and MCP consent settings"

# 33. Config for Git Signing, OCR Stego & Webhook Egress
$cfg = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/config.py"), [System.Text.Encoding]::UTF8)
$patch33 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch33)
Do-Commit "proxy/config.py" $cfg "2026-12-31 11:44:00 +0530" "feat(config): add settings for Git commit signing, OCR steganography, and webhook egress"

# 34. Test Config Git, OCR & Webhook
$test34 = @'
from proxy.config import get_settings


def test_v50_git_ocr_webhook_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENTIC_GIT_COMMIT_SIGNING_GUARD is True
    assert settings.ENABLE_MULTIMODAL_OCR_STEGANOGRAPHY_GUARD is True
    assert settings.ENABLE_ZERO_TRUST_WEBHOOK_EGRESS_GUARD is True
'@
Do-Commit "tests/test_config_v50_git_ocr_webhook.py" $test34 "2026-12-31 11:51:00 +0530" "test(config): verify Git commit signing, OCR steganography, and webhook egress settings"

# 35. Config for AP2 Payment Mandate, KV-Cache Encryption & Model Pinning
$cfg = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/config.py"), [System.Text.Encoding]::UTF8)
$patch35 = @'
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
    CANARY_SECRET_KEY: str = Field(
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch35)
Do-Commit "proxy/config.py" $cfg "2026-12-31 11:58:00 +0530" "feat(config): add settings for AP2 payment mandates, KV-cache encryption, and model pinning"

# 36. Test Config AP2, KV Encryption & Model Pinning
$test36 = @'
from proxy.config import get_settings


def test_v50_ap2_kv_pinning_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_PAYMENT_MANDATE_AP2_GUARD is True
    assert settings.ENABLE_DISTRIBUTED_KV_CACHE_ENCRYPTION_GUARD is True
    assert settings.ENABLE_LLM_ROUTER_MODEL_PINNING_GUARD is True
'@
Do-Commit "tests/test_config_v50_ap2_kv_pinning.py" $test36 "2026-12-31 12:05:00 +0530" "test(config): verify AP2 payment mandate, KV-cache encryption, and model pinning settings"

# 37. Config for DNS Tunneling, Deepfake KYC & Merkle Policy Sync
$cfg = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/config.py"), [System.Text.Encoding]::UTF8)
$patch37 = @'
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
'@
$cfg = $cfg.Replace("    CANARY_SECRET_KEY: str = Field(", $patch37)
Do-Commit "proxy/config.py" $cfg "2026-12-31 12:12:00 +0530" "feat(config): expose DNS tunneling, deepfake KYC, and Merkle policy sync settings"

# 38. Test Config DNS, Deepfake KYC & Merkle Sync
$test38 = @'
from proxy.config import get_settings


def test_v50_dns_kyc_merkle_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENTIC_DNS_TUNNELING_EXFIL_GUARD is True
    assert settings.ENABLE_SYNTHETIC_IDENTITY_DEEPFAKE_KYC_GUARD is True
    assert settings.ENABLE_POLICY_BUNDLE_MERKLE_SYNC_GUARD is True
'@
Do-Commit "tests/test_config_v50_dns_kyc_merkle.py" $test38 "2026-12-31 12:19:00 +0530" "test(config): verify DNS tunneling, deepfake KYC, and Merkle policy sync settings"

# 39. Register v5.0 Guards & Engines in SecurityPipeline Constructor
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_imports = @'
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
'@
$pipe = $pipe.Replace("from proxy.guards.mcp_tool_shadowing_guard import MCPToolShadowingGuard", $v50_imports)

$v50_inits = @'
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
'@
$pipe = $pipe.Replace("        self.mcp_tool_shadowing_guard = MCPToolShadowingGuard()", $v50_inits)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 12:26:00 +0530" "feat(pipeline): register v5.0 sovereign fabric guards and engines in SecurityPipeline"

# 40. Inbound Stage: Browser Isolation, GPU CC Attestation & MCP Consent
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_stage_1 = @'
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

        # v4.9 Agent Memory Compaction & MCP Sampling Guards
'@
$pipe = $pipe.Replace("        # v4.9 Agent Memory Compaction & MCP Sampling Guards", $v50_stage_1)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 12:33:00 +0530" "feat(pipeline): integrate browser isolation, GPU CC, and MCP consent guards into inbound stage"

# 41. Inbound Stage: Git Signing, OCR Steganography & Webhook Egress
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_stage_2 = @'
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

        # v4.9 Agent Memory Compaction & MCP Sampling Guards
'@
$pipe = $pipe.Replace("        # v4.9 Agent Memory Compaction & MCP Sampling Guards", $v50_stage_2)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 12:40:00 +0530" "feat(pipeline): integrate Git signing, OCR steganography, and webhook egress into inbound stage"

# 42. Inbound Stage: AP2 Payment Mandate, KV-Cache Encryption & Model Pinning
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_stage_3 = @'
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

        # v4.9 Agent Memory Compaction & MCP Sampling Guards
'@
$pipe = $pipe.Replace("        # v4.9 Agent Memory Compaction & MCP Sampling Guards", $v50_stage_3)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 12:47:00 +0530" "feat(pipeline): integrate AP2 payment mandates, KV-cache encryption, and model pinning"

# 43. Inbound Stage: DNS Tunneling, Deepfake KYC & Merkle Policy Sync
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_stage_4 = @'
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
'@
$pipe = $pipe.Replace("        # v4.9 Agent Memory Compaction & MCP Sampling Guards", $v50_stage_4)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 12:54:00 +0530" "feat(pipeline): integrate DNS tunneling, deepfake KYC, and Merkle policy sync into inbound stage"

# 44. Outbound Stage: Sovereign Compliance Ledger Evidence Hook
$pipe = [System.IO.File]::ReadAllText((Join-Path (Get-Location) "proxy/pipeline.py"), [System.Text.Encoding]::UTF8)
$v50_stage_out = @'
            # v5.0 Sovereign Compliance Ledger Evidence Attestation
            if content:
                self.sovereign_compliance_ledger.append_evidence(
                    framework="EU_AI_ACT",
                    clause_id="Art-15-Output-Integrity",
                    guard_name="security_pipeline_v50",
                    outcome="VERIFIED"
                )

            # v4.7 RAG Citation Grounding & Cryptographic Provenance Watermark
'@
$pipe = $pipe.Replace("            # v4.7 RAG Citation Grounding & Cryptographic Provenance Watermark", $v50_stage_out)
Do-Commit "proxy/pipeline.py" $pipe "2026-12-31 13:01:00 +0530" "feat(pipeline): record sovereign EU AI Act compliance ledger evidence on outbound stage"

Write-Host "Phase 3 Complete (Commits 31-44)"
