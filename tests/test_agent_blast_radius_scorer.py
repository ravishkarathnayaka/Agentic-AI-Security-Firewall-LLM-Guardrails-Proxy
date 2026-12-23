from proxy.telemetry.agent_blast_radius_scorer import AgentBlastRadiusScorer


def test_critical_blast_radius_triggers_elevation():
    scorer = AgentBlastRadiusScorer()
    res = scorer.compute_score({
        "has_write_tools": True,
        "has_external_network": True,
        "data_classification": "RESTRICTED",
        "subagent_fanout": 5,
    })
    assert res.score == 100.0
    assert res.risk_tier == "CRITICAL"
    assert res.requires_elevation is True


def test_low_blast_radius_readonly_session():
    scorer = AgentBlastRadiusScorer()
    res = scorer.compute_score({"has_write_tools": False, "data_classification": "PUBLIC"})
    assert res.risk_tier == "LOW"
    assert res.requires_elevation is False