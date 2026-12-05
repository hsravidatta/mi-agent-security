from mi_agent import rules


def test_no_security_alerts_rules_out():
    assert rules.analyze({"number": "INC1"}, {"opsramp.alerts": {"alerts": []}})["status"] == "ruled_out"
