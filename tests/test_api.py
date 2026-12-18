from uuid import uuid4
from fastapi.testclient import TestClient
from app.db import get_db_cursor
from app.main import app

client = TestClient(app)


def _register_user(role: str = "reporter") -> tuple[str, str]:
    email = f"opsdesk_{uuid4().hex[:8]}@example.com"
    password = "TestPassword!23"
    resp = client.post(
        "/auth/register",
        json={
            "full_name": f"Test {role.title()}",
            "email": email,
            "password": password,
            "role": role,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["access_token"], email


def test_health_and_audit_headers():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert "X-Request-ID" in resp.headers
    assert "X-Latency-Ms" in resp.headers


def test_rbac_and_human_in_the_loop_triage_flow():
    reporter_token, reporter_email = _register_user("reporter")
    responder_token, responder_email = _register_user("responder")

    created = client.post(
        "/incidents",
        headers={"Authorization": f"Bearer {reporter_token}"},
        json={
            "title": "API 500 timeout spike",
            "description": "Gateway returning 500 latency errors on /orders",
            "severity": "medium",
        },
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["id"]

    forbidden = client.post(
        f"/incidents/{incident_id}/triage/suggest",
        headers={"Authorization": f"Bearer {reporter_token}"},
    )
    assert forbidden.status_code == 403

    triage_resp = client.post(
        f"/incidents/{incident_id}/triage/suggest",
        headers={"Authorization": f"Bearer {responder_token}"},
    )
    assert triage_resp.status_code == 201, triage_resp.text
    triage_id = triage_resp.json()["triage_id"]
    assert triage_resp.json()["decision"] == "pending"

    review_resp = client.post(
        f"/triage/{triage_id}/review",
        headers={"Authorization": f"Bearer {responder_token}"},
        json={"decision": "approved", "reviewer_note": "Confirmed during on-call check"},
    )
    assert review_resp.status_code == 200, review_resp.text

    duplicate = client.post(
        f"/triage/{triage_id}/review",
        headers={"Authorization": f"Bearer {responder_token}"},
        json={"decision": "rejected"},
    )
    assert duplicate.status_code == 409

    with get_db_cursor() as cur:
        cur.execute("DELETE FROM incidents WHERE id = %s", (incident_id,))
        cur.execute("DELETE FROM users WHERE email IN (%s, %s)", (reporter_email, responder_email))
def test_human_in_the_loop_triage_rejection_keeps_open():
    reporter_token, reporter_email = _register_user("reporter")
    responder_token, responder_email = _register_user("responder")

    created = client.post(
        "/incidents",
        headers={"Authorization": f"Bearer {reporter_token}"},
        json={
            "title": "Minor UI alignment issue",
            "description": "Button slightly off on settings page",
            "severity": "low",
        },
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["id"]

    triage_resp = client.post(
        f"/incidents/{incident_id}/triage/suggest",
        headers={"Authorization": f"Bearer {responder_token}"},
    )
    assert triage_resp.status_code == 201, triage_resp.text
    triage_id = triage_resp.json()["triage_id"]

    review_resp = client.post(
        f"/triage/{triage_id}/review",
        headers={"Authorization": f"Bearer {responder_token}"},
        json={"decision": "rejected", "reviewer_note": "False alarm"},
    )
    assert review_resp.status_code == 200, review_resp.text

    incidents_resp = client.get(
        "/incidents",
        headers={"Authorization": f"Bearer {responder_token}"},
    )
    assert incidents_resp.status_code == 200
    row = next(i for i in incidents_resp.json() if i["id"] == incident_id)
    assert row["status"] == "open"
    assert row["severity"] == "low"

    with get_db_cursor() as cur:
        cur.execute("DELETE FROM incidents WHERE id = %s", (incident_id,))
        cur.execute("DELETE FROM users WHERE email IN (%s, %s)", (reporter_email, responder_email))