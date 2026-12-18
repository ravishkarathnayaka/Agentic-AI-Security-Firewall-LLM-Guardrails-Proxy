import pytest
from proxy.telemetry.mcp_policy_compliance_reporter import MCPPolicyComplianceReporter


def test_compliance_reporter_metrics():
    rep = MCPPolicyComplianceReporter()
    rep.record_decision("mcp_tool_shadowing_guard", "OWASP-ASI-02", blocked=True)
    rep.record_decision("oauth_token_scope_downgrade_guard", "OWASP-ASI-03", blocked=False)
    report = rep.generate_report()
    assert report["total_evaluations"] == 2
    assert report["total_blocked"] == 1
    assert report["controls"]["OWASP-ASI-02"]["blocked"] == 1
    assert report["compliance_status"] == "ENFORCING"