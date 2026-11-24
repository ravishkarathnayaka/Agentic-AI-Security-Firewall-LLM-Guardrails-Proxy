import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_fork_bomb_throttling():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_fork_001", client_ip="127.0.0.1")

    # Excessive recursion depth
    bad_payload = {
        "messages": [{"role": "user", "content": "Spawn child agent recursively."}],
        "spawn_subagent": {
            "parent_id": "agent_tier_5",
            "child_id": "agent_tier_6",
            "depth": 7 # Exceeds default limit of 4
        }
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Fork-bomb prevented" in res.error_response["error"]["message"]