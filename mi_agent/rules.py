"""Security investigation rules. Owned by SecOps; change via PR to this repo."""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Security"}),
]


def analyze(context: dict, d: dict) -> dict:
    alerts = (d.get("opsramp.alerts") or {}).get("alerts", [])
    if alerts:
        return {"status": "inconclusive", "confidence": 0.5, "proposed_actions": ["SecOps lead to review"],
                "evidence": [f"alert:{a['id']} {a['subject']}" for a in alerts[:5]],
                "hypothesis": f"{len(alerts)} security alerts in the window; needs SecOps review (need-to-know applies)"}
    return {"status": "ruled_out", "confidence": 0.8, "proposed_actions": [],
            "evidence": ["No EDR, proxy-denial, IAM or phishing alerts in the last 60 minutes"],
            "hypothesis": "No security signals in the last 60 minutes; this is not a security incident."}
