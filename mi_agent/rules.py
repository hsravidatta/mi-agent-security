"""Security investigation rules. Owned by SecOps; change via PR to this repo.

Evidence: security alerts in OpsRamp and ServiceNow ITOM Health (EDR, IAM, proxy denials), and Splunk lines showing
authentication failures or access denials on the impacted hosts.
"""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Security"}),
    ("sn.itom.alerts", {}),
    ("splunk.search", {"terms": "\"authentication failure\" OR \"access denied\" OR malware OR quarantine", "minutes": 60,
                       "limit": 10}),
]
SEC_WORDS = ("edr", "malware", "ransom", "phish", "iam", "auth", "denied", "quarantine", "intrusion", "security")


def analyze(context: dict, d: dict) -> dict:
    alerts = [f"alert:{a['id']} {a['subject']}" for a in (d.get("opsramp.alerts") or {}).get("alerts", [])]
    alerts += [f"itom:{a.get('number')} {a.get('type')} on {a.get('node')}" for a in (d.get("sn.itom.alerts") or {}).get("alerts", [])
               if any(w in f"{a.get('type')} {a.get('description')}".lower() for w in SEC_WORDS)]
    logs = [e for e in (d.get("splunk.search") or {}).get("events", [])
            if any(w in (e.get("raw") or "").lower() for w in SEC_WORDS)]
    if logs:
        alerts.append(f"Splunk: {len(logs)} security-relevant log line(s), latest on {logs[0].get('host')}")
    if alerts:
        return {"status": "inconclusive", "confidence": 0.5, "proposed_actions": ["SecOps lead to review"],
                "evidence": alerts[:6],
                "hypothesis": f"{len(alerts)} security signal(s) in the window; needs SecOps review (need-to-know applies)"}
    return {"status": "ruled_out", "confidence": 0.8, "proposed_actions": [],
            "evidence": ["No EDR, proxy-denial, IAM or phishing alerts and no security errors in the logs in the last 60 minutes"],
            "hypothesis": "No security signals in the last 60 minutes; this is not a security incident."}
