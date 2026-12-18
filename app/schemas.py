from typing import Literal, Optional
from pydantic import BaseModel, EmailStr, Field

RoleType = Literal["reporter", "responder", "admin"]
SeverityType = Literal["low", "medium", "high", "critical"]
StatusType = Literal["open", "pending_triage", "in_progress", "resolved"]
DecisionType = Literal["approved", "rejected"]


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: RoleType = "reporter"


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: RoleType


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5, max_length=4000)
    severity: SeverityType = "medium"


class IncidentResponse(BaseModel):
    id: int
    title: str
    description: str
    severity: SeverityType
    status: StatusType
    reported_by: int
    assigned_to: Optional[int] = None


class TriageReviewRequest(BaseModel):
    decision: DecisionType
    reviewer_note: Optional[str] = Field(default=None, max_length=500)
