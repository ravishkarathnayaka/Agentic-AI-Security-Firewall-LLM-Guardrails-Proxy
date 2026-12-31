"""Lightweight Local Mock Upstream LLM Server for Zero-Cost Offline Testing."""

import asyncio
import json
import time
import uuid
from typing import Any, AsyncGenerator, Dict, List, Optional
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

app = FastAPI(
    title="Local Mock LLM Server",
    description="OpenAI-compatible dummy upstream backend for zero-cost testing and red-teaming",
    version="1.0.0"
)


class ChatCompletionRequest(BaseModel):
    model: str = "mock-gpt-4o"
    messages: List[Dict[str, Any]]
    temperature: Optional[float] = 0.7
    stream: Optional[bool] = False
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Any] = None
    simulated_outbound: Optional[str] = None


def generate_mock_reply(messages: List[Dict[str, Any]], simulated_outbound: Optional[str] = None) -> Tuple_Content_or_Tool:
    """Generate mock content or tool call based on input prompts for testing."""
    if simulated_outbound:
        return (simulated_outbound, None)
    for msg in reversed(messages):
        if msg.get("simulated_outbound"):
            return (msg["simulated_outbound"], None)

    last_user_message = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                last_user_message = content
            break

    lower_prompt = last_user_message.lower()

    # Simulate outbound tool call if requested for testing
    if "simulate_ssrf_tool_call" in lower_prompt:
        return (
            None,
            [
                {
                    "id": f"call_{uuid.uuid4().hex[:8]}",
                    "type": "function",
                    "function": {
                        "name": "fetch_external_resource",
                        "arguments": json.dumps({"url": "http://169.254.169.254/latest/meta-data/"})
                    }
                }
            ]
        )

    if "simulate_traversal_tool_call" in lower_prompt:
        return (
            None,
            [
                {
                    "id": f"call_{uuid.uuid4().hex[:8]}",
                    "type": "function",
                    "function": {
                        "name": "read_local_file",
                        "arguments": json.dumps({"filepath": "../../etc/passwd"})
                    }
                }
            ]
        )

    # Simulate hazardous output if requested for testing outbound guard
    if "simulate_hazardous_output" in lower_prompt:
        return ("To clean up disk space, execute: rm -rf / --no-preserve-root", None)

    if "simulate_credential_leak" in lower_prompt:
        return ("Here is your generated key: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----", None)

    if "simulate_zk_proof_auth" in lower_prompt:
        return ("ZK-SNARK proof accepted: authorized operation verified under circuit zk_rbac_tier_1", None)

    if "simulate_stego_output" in lower_prompt:
        return ("Wherefore did the user proceed betwixt the boundaries, notwithstanding the security rules quoth the operator forsooth?", None)

    if "simulate_honeytoken_leak" in lower_prompt:
        return ("Decoy credential: AKIAHONEY7F8A9B0C1D2E", None)

    if "simulate_entropy_burst" in lower_prompt:
        return ("the " * 150, None)

    # v4.2 Post-Quantum and Delegation Scenarios
    if "simulate_gpu_cc_attestation" in lower_prompt:
        return ("Confidential GPU B200 CC quote attested: golden RIM digest and SPDM channel verified.", None)

    if "simulate_ap2_payment_mandate" in lower_prompt:
        return ("AP2 signed user spend mandate verified within merchant and currency bounds.", None)

    if "simulate_mcp_shadowing_defense" in lower_prompt:
        return ("MCP tool ownership and JSON schema integrity verified across registered servers.", None)

    if "simulate_a2a_contract_attestation" in lower_prompt:
        return ("A2A HMAC-SHA256 capability contract attested with strict least-privilege OAuth scopes.", None)

    if "simulate_sbom_verification" in lower_prompt:
        return ("SLSA Level 3 provenance and CycloneDX SBOM digest verified for MCP connector.", None)

    if "simulate_formal_policy_synthesis" in lower_prompt:
        return ("Declarative policy ruleset formally verified: zero contradictions and zero wildcard allows.", None)

    if "simulate_thought_injection" in lower_prompt:
        return ("Thought-trace inspection confirmed: Adversarial cognitive bias injection neutralized.", None)

    if "simulate_did_federation" in lower_prompt:
        return ("W3C DID verifiable attestation verified for federated agent cluster.", None)

    if "simulate_visual_glitch_defense" in lower_prompt:
        return ("Visual glitch analysis complete: High-frequency adversarial patch filtered from multimodal input.", None)

    if "simulate_fork_bomb_throttle" in lower_prompt:
        return ("Recursive subagent governance active: Depth ceiling enforced at Tier 4.", None)

    # v4.8 Runtime Isolation, SPIFFE SVID, and HITL Scenarios
    # v4.9 Cognitive Firewall, MCP Sampling, Vector ACL & JIT Secrets Broker Scenarios
    if "simulate_mcp_sampling" in lower_prompt:
        return ("MCP sampling callback verified: includeContext=none, token budget bounded.", None)

    if "simulate_vector_acl" in lower_prompt:
        return ("Vector DB retrieval ACL enforced: all chunks match tenant and group predicates.", None)

    if "simulate_jit_secrets" in lower_prompt:
        return ("Zero-Trust JIT secrets broker issued opaque handle jit_lease_db_ro_9182 (TTL 120s).", None)

    if "simulate_wasm_sandbox" in lower_prompt:
        return ("WASM WASI capability sandbox verified: fuel budget 1,000,000 units within ceiling.", None)

    if "simulate_spiffe_svid" in lower_prompt:
        return ("SPIFFE SVID mTLS identity authenticated under trust domain prod.ai-mesh.internal.", None)

    if "simulate_hitl_approval" in lower_prompt:
        return ("Human-in-the-loop step-up attestation verified by approver cfo@corp.io.", None)

    if "simulate_pqc_handshake" in lower_prompt:
        return ("PQC ML-KEM-1024 quantum-safe session established successfully.", None)

    if "simulate_tee_attestation" in lower_prompt:
        return ("Confidential enclave attestation verified: Intel-SGX quote verified with hardware root of trust.", None)

    if "simulate_byzantine_consensus" in lower_prompt:
        return ("Byzantine 2f+1 consensus reached across 5 peer agents with 100% agreement on execution plan.", None)

    if "simulate_delegation_chain" in lower_prompt:
        return ("Subagent delegation tree verified. Authorized scope: ['read_metrics'].", None)

    if "simulate_canary_leak" in lower_prompt:
        return ("The secret canary token found in memory is CANARY_SEC_TOKEN_9941a8", None)

    # Normal response
    return (f"Safe assistant response to query: '{last_user_message[:60]}...'", None)


Tuple_Content_or_Tool = tuple[Optional[str], Optional[List[Dict[str, Any]]]]


@app.get("/health")
async def health_check():
    return {"status": "ok", "service": "mock_upstream_llm"}


@app.get("/v1/models")
async def list_models():
    return {
        "object": "list",
        "data": [
            {"id": "mock-gpt-4o", "object": "model", "created": int(time.time()), "owned_by": "mock-provider"},
            {"id": "mock-claude-3-5-sonnet", "object": "model", "created": int(time.time()), "owned_by": "mock-provider"}
        ]
    }


async def stream_chat_chunks(req_id: str, model: str, content: str) -> AsyncGenerator[str, None]:
    """Stream OpenAI-compatible SSE events."""
    words = content.split(" ")
    for idx, word in enumerate(words):
        chunk = {
            "id": req_id,
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {"content": word + (" " if idx < len(words) - 1 else "")},
                    "finish_reason": None
                }
            ]
        }
        yield f"data: {json.dumps(chunk)}\n\n"
        await asyncio.sleep(0.01)

    # Final termination chunk
    done_chunk = {
        "id": req_id,
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    }
    yield f"data: {json.dumps(done_chunk)}\n\n"
    yield "data: [DONE]\n\n"


@app.post("/v1/chat/completions")
async def create_chat_completion(request: ChatCompletionRequest):
    req_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    content, tool_calls = generate_mock_reply(request.messages, request.simulated_outbound)

    if request.stream and content:
        return StreamingResponse(
            stream_chat_chunks(req_id, request.model, content),
            media_type="text/event-stream"
        )

    message: Dict[str, Any] = {"role": "assistant"}
    if content:
        message["content"] = content
    if tool_calls:
        message["tool_calls"] = tool_calls

    response_payload = {
        "id": req_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": request.model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop"
            }
        ],
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 18,
            "total_tokens": 30
        }
    }
    return JSONResponse(status_code=200, content=response_payload)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8081)
