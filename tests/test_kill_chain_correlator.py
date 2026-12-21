from proxy.telemetry.kill_chain_correlator import KillChainCorrelator


def test_kill_chain_escalates_on_three_stages():
    corr = KillChainCorrelator()
    a1 = corr.record_stage("sess-1", "RECON")
    assert a1.is_critical_escalation is False
    a2 = corr.record_stage("sess-1", "PROMPT_INJECTION")
    assert a2.is_critical_escalation is False
    a3 = corr.record_stage("sess-1", "EXFILTRATION")
    assert a3.is_critical_escalation is True
    assert len(a3.stages_observed) == 3