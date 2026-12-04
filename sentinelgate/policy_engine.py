"""
SentinelGate - Policy Engine
Evaluates security policies based on scan results and destination context.
Supports dynamic rule toggling, action overrides, and trusted destination allowlists.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional
from detection_engine import ScanResult


@dataclass
class PolicyDecision:
    action: str          # ALLOW, BLOCK, WARN
    reason: str
    triggered_rules: List[str]


class PolicyEngine:
    """
    Evaluates a set of named rules against a ScanResult.
    Supports allowlisted destinations and runtime rule updates.
    """

    def __init__(self, allowlist: Optional[List[str]] = None):
        self._rules = self._default_rules()
        self._allowlist: List[str] = list(allowlist) if allowlist is not None else [
            "localhost",
            "127.0.0.1",
        ]

    def _default_rules(self) -> List[Dict]:
        return [
            {
                "id": "crit_secrets",
                "name": "Block critical secrets",
                "severity_match": ["CRITICAL"],
                "action": "BLOCK",
                "enabled": True,
                "description": "Block any transmission containing API keys, database URIs, private keys, or tokens.",
            },
            {
                "id": "high_data",
                "name": "Block high-severity data",
                "severity_match": ["HIGH"],
                "action": "BLOCK",
                "enabled": True,
                "description": "Block transmissions with high-severity sensitive data (credit cards, SSNs, JWTs, Bearer tokens, passwords).",
            },
            {
                "id": "med_data",
                "name": "Warn on medium-severity data",
                "severity_match": ["MEDIUM"],
                "action": "WARN",
                "enabled": True,
                "description": "Warn when medium-severity data like emails or phone numbers are detected.",
            },
            {
                "id": "low_data",
                "name": "Log low-severity data",
                "severity_match": ["LOW"],
                "action": "WARN",
                "enabled": True,
                "description": "Log low-severity signals such as internal IP addresses.",
            },
        ]

    def get_rules(self) -> List[Dict]:
        return [dict(r) for r in self._rules]

    def update_rule(self, rule_id: str, enabled: Optional[bool] = None, action: Optional[str] = None) -> bool:
        for rule in self._rules:
            if rule["id"] == rule_id:
                if enabled is not None:
                    rule["enabled"] = bool(enabled)
                if action in ("BLOCK", "WARN", "ALLOW"):
                    rule["action"] = action
                return True
        return False

    def get_allowlist(self) -> List[str]:
        return list(self._allowlist)

    def set_allowlist(self, domains: List[str]):
        self._allowlist = [d.strip().lower() for d in domains if d and d.strip()]

    def is_allowlisted(self, destination: Optional[str]) -> bool:
        if not destination:
            return False
        dest = destination.strip().lower().split(":")[0]
        return any(dest == d or dest.endswith("." + d) for d in self._allowlist)

    def evaluate(self, scan_result: ScanResult, destination: Optional[str] = None) -> PolicyDecision:
        if not scan_result.is_sensitive:
            return PolicyDecision(
                action="ALLOW",
                reason="No sensitive data detected.",
                triggered_rules=[],
            )

        if self.is_allowlisted(destination):
            return PolicyDecision(
                action="ALLOW",
                reason=f"Destination '{destination}' is on the trusted allowlist.",
                triggered_rules=["Trusted Destination Allowlist"],
            )

        triggered = []
        final_action = "ALLOW"
        final_reason = "Passed all active policy rules."

        for rule in self._rules:
            if not rule.get("enabled", True):
                continue
            for detection in scan_result.detections:
                if detection.severity in rule["severity_match"]:
                    triggered.append(rule["name"])
                    if rule["action"] == "BLOCK":
                        final_action = "BLOCK"
                        final_reason = rule["description"]
                    elif rule["action"] == "WARN" and final_action != "BLOCK":
                        final_action = "WARN"
                        final_reason = rule["description"]

        triggered = list(dict.fromkeys(triggered))

        return PolicyDecision(
            action=final_action,
            reason=final_reason,
            triggered_rules=triggered,
        )
