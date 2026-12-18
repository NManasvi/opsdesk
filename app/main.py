from datetime import datetime, timezone
from time import perf_counter
from typing import Optional
from uuid import uuid4
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse
import jwt

from app.config import get_settings
from app.db import get_db_cursor
from app.schemas import (
    IncidentCreate,
    IncidentResponse,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    TriageReviewRequest,
)
from app.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.triage import generate_triage_suggestion

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.1.0")


def _write_audit_log(
    request_id: str,
    actor_user_id: Optional[int],
    method: str,
    path: str,
    status_code: int,
    latency_ms: float,
    error_detail: Optional[str] = None,
) -> None:
    try:
        with get_db_cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_logs
                    (request_id, actor_user_id, method, path, status_code, latency_ms, error_detail)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    request_id,
                    actor_user_id,
                    method[:10],
                    path[:255],
                    status_code,
                    round(latency_ms, 2),
                    error_detail[:500] if error_detail else None,
                ),
            )
    except Exception:
        # Never mask the primary HTTP response if audit logging fails
        pass


@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid4())
    request.state.request_id = request_id
    start = perf_counter()
    error_detail = None
    actor_id = None

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token)
            actor_id = int(payload["sub"])
        except Exception:
            actor_id = None

    try:
        response = await call_next(request)
        status_code = response.status_code
    except Exception as exc:
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        error_detail = str(exc)
        latency_ms = (perf_counter() - start) * 1000
        _write_audit_log(request_id, actor_id, request.method, request.url.path, status_code, latency_ms, error_detail)
        raise

    latency_ms = (perf_counter() - start) * 1000
    if status_code >= 400:
        error_detail = f"HTTP {status_code}"
    _write_audit_log(request_id, actor_id, request.method, request.url.path, status_code, latency_ms, error_detail)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Latency-Ms"] = f"{latency_ms:.2f}"
    return response


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")

    with get_db_cursor() as cur:
        cur.execute("SELECT id, full_name, email, role FROM users WHERE id = %s", (user_id,))
        user = cur.fetchone()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


def require_roles(*allowed_roles: str):
    def _checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user
    return _checker


@app.get("/health")
def health():
    with get_db_cursor() as cur:
        cur.execute("SELECT 1 AS ok")
        row = cur.fetchone()
    return {"status": "ok", "db": row["ok"] == 1, "env": settings.app_env}


@app.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest):
    with get_db_cursor() as cur:
        cur.execute("SELECT id FROM users WHERE email = %s", (payload.email.lower(),))
        if cur.fetchone():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

        pw_hash = hash_password(payload.password)
        cur.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role)
            VALUES (%s, %s, %s, %s)
            """,
            (payload.full_name.strip(), payload.email.lower(), pw_hash, payload.role),
        )
        user_id = cur.lastrowid

    token = create_access_token(subject=str(user_id), role=payload.role)
    return TokenResponse(access_token=token, role=payload.role)


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest):
    with get_db_cursor() as cur:
        cur.execute(
            "SELECT id, password_hash, role FROM users WHERE email = %s",
            (payload.email.lower(),),
        )
        user = cur.fetchone()

    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = create_access_token(subject=str(user["id"]), role=user["role"])
    return TokenResponse(access_token=token, role=user["role"])


@app.post("/incidents", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(payload: IncidentCreate, user: dict = Depends(get_current_user)):
    with get_db_cursor() as cur:
        cur.execute(
            """
            INSERT INTO incidents (title, description, severity, status, reported_by)
            VALUES (%s, %s, %s, 'open', %s)
            """,
            (payload.title.strip(), payload.description.strip(), payload.severity, user["id"]),
        )
        incident_id = cur.lastrowid
        cur.execute(
            "SELECT id, title, description, severity, status, reported_by, assigned_to FROM incidents WHERE id = %s",
            (incident_id,),
        )
        row = cur.fetchone()
    return IncidentResponse(**row)


@app.get("/incidents", response_model=list[IncidentResponse])
def list_incidents(user: dict = Depends(get_current_user)):
    with get_db_cursor() as cur:
        cur.execute(
            """
            SELECT id, title, description, severity, status, reported_by, assigned_to
            FROM incidents
            ORDER BY id DESC
            LIMIT 100
            """
        )
        rows = cur.fetchall()
    return [IncidentResponse(**r) for r in rows]


@app.post("/incidents/{incident_id}/triage/suggest", status_code=status.HTTP_201_CREATED)
def suggest_triage(incident_id: int, user: dict = Depends(require_roles("responder", "admin"))):
    with get_db_cursor() as cur:
        cur.execute("SELECT id, title, description, severity FROM incidents WHERE id = %s", (incident_id,))
        incident = cur.fetchone()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

        suggestion = generate_triage_suggestion(
            incident["title"], incident["description"], incident["severity"]
        )
        cur.execute(
            """
            INSERT INTO triage_logs
                (incident_id, suggested_severity, suggested_category, ai_summary, model_source, decision)
            VALUES (%s, %s, %s, %s, %s, 'pending')
            """,
            (
                incident_id,
                suggestion.suggested_severity,
                suggestion.suggested_category,
                suggestion.ai_summary,
                suggestion.model_source,
            ),
        )
        triage_id = cur.lastrowid
        cur.execute(
            "UPDATE incidents SET status = 'pending_triage' WHERE id = %s",
            (incident_id,),
        )
    return {
        "triage_id": triage_id,
        "incident_id": incident_id,
        "decision": "pending",
        "suggested_severity": suggestion.suggested_severity,
        "suggested_category": suggestion.suggested_category,
        "model_source": suggestion.model_source,
    }


@app.post("/triage/{triage_id}/review")
def review_triage(
    triage_id: int,
    payload: TriageReviewRequest,
    user: dict = Depends(require_roles("responder", "admin")),
):
    reviewed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    with get_db_cursor() as cur:
        cur.execute(
            "SELECT id, incident_id, suggested_severity, decision FROM triage_logs WHERE id = %s",
            (triage_id,),
        )
        triage = cur.fetchone()
        if not triage:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Triage log not found")
        if triage["decision"] != "pending":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Triage log already reviewed")

        cur.execute(
            """
            UPDATE triage_logs
            SET decision = %s, reviewed_by = %s, reviewer_note = %s, reviewed_at = %s
            WHERE id = %s
            """,
            (payload.decision, user["id"], payload.reviewer_note, reviewed_at, triage_id),
        )

        if payload.decision == "approved":
            cur.execute(
                """
                UPDATE incidents
                SET severity = %s, status = 'in_progress', assigned_to = COALESCE(assigned_to, %s)
                WHERE id = %s
                """,
                (triage["suggested_severity"], user["id"], triage["incident_id"]),
            )
        else:
            cur.execute(
                "UPDATE incidents SET status = 'open' WHERE id = %s",
                (triage["incident_id"],),
            )

    return {
        "triage_id": triage_id,
        "incident_id": triage["incident_id"],
        "decision": payload.decision,
        "reviewed_by": user["id"],
    }


@app.get("/", response_class=HTMLResponse)
def console_ui():
    return """
    <!doctype html>
    <html>
    <head><meta charset="utf-8"><title>OpsDesk Console</title></head>
    <body style="font-family: sans-serif; max-width: 720px; margin: 2rem auto;">
      <h2>OpsDesk — Incident & Human-in-the-Loop Triage</h2>
      <p>API docs available at <a href="/docs">/docs</a>. Use Bearer JWT tokens to create incidents,
      request AI triage suggestions, and approve or reject them.</p>
    </body>
    </html>
    """
