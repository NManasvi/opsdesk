from app.triage import generate_triage_suggestion


def test_triage_critical_outage():
    res = generate_triage_suggestion(
        title="Payment gateway outage",
        description="Checkout is completely down with payment fail errors",
        current_severity="medium",
    )
    assert res.suggested_severity == "critical"
    assert res.suggested_category == "service_reliability"
    assert res.model_source == "rule_fallback_v1"


def test_triage_database_and_high_latency():
    res = generate_triage_suggestion(
        title="MySQL pool timeout",
        description="Error spike and latency on SQL queries",
        current_severity="low",
    )
    assert res.suggested_severity == "high"
    assert res.suggested_category == "database_operations"


def test_triage_auth_fallback_severity():
    res = generate_triage_suggestion(
        title="JWT token scope check",
        description="Review RBAC permission mapping",
        current_severity="medium",
    )
    assert res.suggested_severity == "medium"
    assert res.suggested_category == "identity_and_access"
