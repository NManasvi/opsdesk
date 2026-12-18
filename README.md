# OpsDesk

Full-stack incident management and human-in-the-loop AI triage service built with **FastAPI**, **MySQL 8**, **JWT + bcrypt RBAC**, and **pytest**.

## Stack & Architecture
- **API:** FastAPI + Uvicorn (`app/main.py`, `app/schemas.py`)
- **Database:** MySQL 8 (`opsdesk` schema: `users`, `incidents`, `triage_logs`, `audit_logs`) with pooled connections (`app/db.py`)
- **Security:** `bcrypt` password hashing, HS256 JWT tokens, role-based access control (`reporter`, `responder`, `admin`) (`app/security.py`)
- **AI Triage:** Deterministic/rule-fallback suggestion engine (`app/triage.py`) requiring human approval or rejection before mutating incident severity/status
- **Observability:** Per-request `X-Request-ID`, `X-Latency-Ms`, and `audit_logs` persistence

## Run Locally
```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
pytest -v
```
