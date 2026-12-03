"""Pure, explainable process classification; no kernel dependency."""

import os

from lineage.policy import EXPECTED, HIGH_RISK, SHELLS, Policy

HIGH_RISK_PARENTS = HIGH_RISK
LEGITIMATE_PARENTS = EXPECTED


def classify_event(parent: str, child: str, policy: Policy | None = None) -> dict:
    """Classify a direct parent/child exec relationship, not an attack verdict."""
    policy = policy or Policy()
    parent_name = os.path.basename(parent.strip())
    child_name = os.path.basename(child.strip())
    # Login shells spawned by sshd are legitimate; without session context
    # classify them as warning rather than silently dropping or overclaiming.
    if child_name not in policy.shells:
        return {"level": "NONE", "reason": f"{child_name} is not a shell"}
    if (parent_name, child_name) in policy.allowed_pairs:
        return {"level": "NONE", "reason": "Explicitly allowed process pair"}
    if parent_name in policy.high_risk:
        return {
            "level": "CRITICAL",
            "reason": f"{parent_name} is a high-risk service and spawned {child_name}",
        }
    if parent_name in policy.expected:
        return {
            "level": "NONE",
            "reason": f"{parent_name} spawning {child_name} is expected",
        }
    return {
        "level": "WARNING",
        "reason": f"{parent_name or 'unknown parent'} is not recognised and spawned {child_name}",
    }
