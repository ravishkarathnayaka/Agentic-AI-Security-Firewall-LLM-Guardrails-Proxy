from proxy.config import ProxySettings


def test_v49_phishing_lineage_and_deadlock_overrides():
    s = ProxySettings(ENABLE_CALENDAR_EMAIL_PHISHING_GUARD=False)
    assert s.ENABLE_CALENDAR_EMAIL_PHISHING_GUARD is False
    assert s.ENABLE_FINETUNE_POISON_LINEAGE_GUARD is True
    assert s.ENABLE_MULTI_AGENT_DEADLOCK_GUARD is True