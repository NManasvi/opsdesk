from dataclasses import dataclass


@dataclass
class TriageResult:
    suggested_severity: str
    suggested_category: str
    ai_summary: str
    model_source: str = "rule_fallback_v1"


def generate_triage_suggestion(title: str, description: str, current_severity: str) -> TriageResult:
    text = f"{title} {description}".lower()

    if any(k in text for k in ("outage", "down", "ransomware", "data leak", "breach", "payment fail")):
        severity = "critical"
    elif any(k in text for k in ("timeout", "500", "latency", "error spike", "auth fail", "degraded")):
        severity = "high"
    elif any(k in text for k in ("slow", "ui", "typo", "minor")):
        severity = "low"
    else:
        severity = current_severity

    if any(k in text for k in ("auth", "login", "token", "jwt", "permission", "rbac")):
        category = "identity_and_access"
    elif any(k in text for k in ("mysql", "sql", "deadlock", "pool", "database", "schema")):
        category = "database_operations"
    elif any(k in text for k in ("timeout", "500", "api", "gateway", "latency", "dns")):
        category = "service_reliability"
    else:
        category = "general_operations"

    summary = (
        f"Suggested {severity} severity under '{category}' based on reported symptoms. "
        f"Requires responder/admin approval before mutating incident state."
    )

    return TriageResult(
        suggested_severity=severity,
        suggested_category=category,
        ai_summary=summary,
        model_source="rule_fallback_v1",
    )
