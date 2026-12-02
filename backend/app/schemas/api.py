"""Pydantic v2 strict request/response contracts."""
from __future__ import annotations

import re
import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

RoleName = Literal["patient", "caregiver", "clinician", "pharmacist", "super_admin", "compliance_auditor"]
GranteeRole = Literal["caregiver", "clinician", "pharmacist"]
Purpose = Literal[
    "view_profile", "view_meds", "log_adherence", "view_adherence", "rag_query", "prescribe", "verify_meds"
]
Language = Literal["en", "te", "hi", "ta"]
BloodGroup = Literal["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"]

# Purposes each grantee role may be granted (data minimisation, DPDP s.6).
ALLOWED_PURPOSES: dict[str, frozenset[str]] = {
    "caregiver": frozenset({"view_profile", "view_meds", "log_adherence", "view_adherence", "rag_query"}),
    "clinician": frozenset({"view_profile", "view_meds", "view_adherence", "rag_query", "prescribe"}),
    "pharmacist": frozenset({"view_meds", "verify_meds"}),
}


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)


class Lenient(BaseModel):
    """Responses / ORM-backed models (strict mode would reject UUID/datetime coercion from ORM rows)."""

    model_config = ConfigDict(from_attributes=True, extra="forbid")


# ── Auth ─────────────────────────────────────────────────────────────────────
class RegisterPatientRequest(Strict):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(min_length=1, max_length=200)
    preferred_language: Language = "en"

    @field_validator("password")
    @classmethod
    def _complexity(cls, v: str) -> str:
        classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if classes < 3:
            raise ValueError("password must mix at least 3 of: lowercase, uppercase, digits, symbols")
        return v


class LoginRequest(Strict):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TotpVerifyRequest(Strict):
    code: str | None = Field(default=None, pattern=r"^\d{6}$")
    backup_code: str | None = Field(default=None, min_length=11, max_length=11)


class TotpEnrollResponse(Lenient):
    provisioning_uri: str
    secret: str
    backup_codes: list[str]


class LoginResponse(Lenient):
    status: Literal["authenticated", "mfa_required", "mfa_enrollment_required"]
    role: RoleName
    user_id: uuid.UUID
    access_expires_at: datetime | None = None


class MeResponse(Lenient):
    user_id: uuid.UUID
    email: str
    role: RoleName
    totp_enabled: bool
    amr: list[str]


# ── Profile ──────────────────────────────────────────────────────────────────
class ProfileUpdate(Strict):
    full_name: str | None = Field(default=None, max_length=200)
    phone: str | None = Field(default=None, max_length=32)
    address: str | None = Field(default=None, max_length=500)
    emergency_contact: str | None = Field(default=None, max_length=200)
    dob: date | None = None
    blood_group: BloodGroup | None = None
    allergies: list[str] | None = Field(default=None, max_length=50)
    chronic_conditions: list[str] | None = Field(default=None, max_length=50)
    preferred_language: Language | None = None

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)


class ProfileOut(Lenient):
    user_id: uuid.UUID
    full_name: str | None
    phone: str | None
    address: str | None
    emergency_contact: str | None
    dob: str | None
    blood_group: str | None
    allergies: list[str]
    chronic_conditions: list[str]
    preferred_language: str


# ── Consent ──────────────────────────────────────────────────────────────────
class ConsentInviteRequest(Strict):
    grantee_role: GranteeRole
    purpose_scope: list[Purpose] = Field(min_length=1, max_length=7)


class ConsentInviteResponse(Lenient):
    grant_id: uuid.UUID
    otp: str
    expires_at: datetime


class ConsentRedeemRequest(Strict):
    grant_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    otp: str = Field(pattern=r"^\d{6}$")


class ConsentOut(Lenient):
    id: uuid.UUID
    patient_id: uuid.UUID
    grantee_user_id: uuid.UUID | None
    grantee_role: str
    purpose_scope: list[str]
    status: str
    otp_expires_at: datetime | None
    granted_at: datetime | None
    revoked_at: datetime | None


class ErasureRequest(Strict):
    password: str = Field(min_length=1, max_length=128)
    confirmation_phrase: Literal["ERASE MY DATA"]


# ── Clinical ─────────────────────────────────────────────────────────────────
class ScheduleIn(Strict):
    cron_expression: str = Field(min_length=9, max_length=100)
    timezone: str = Field(default="Asia/Kolkata", max_length=64)
    with_food: bool = False
    special_instructions: str | None = Field(default=None, max_length=500)
    start_date: date
    end_date: date | None = None

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)


class MedicationCreate(Strict):
    drug_name: str = Field(min_length=1, max_length=200)
    generic_name: str = Field(min_length=1, max_length=200)
    rxnorm_code: str | None = Field(default=None, pattern=r"^\d{1,12}$")
    dosage_strength: str = Field(min_length=1, max_length=50)
    form: Literal["tablet", "capsule", "injection"]
    schedule: ScheduleIn

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)


class MedicationOut(Lenient):
    id: uuid.UUID
    patient_id: uuid.UUID
    prescribed_by_clinician_id: uuid.UUID
    verified_by_pharmacist_id: uuid.UUID | None
    drug_name: str
    generic_name: str
    rxnorm_code: str | None
    dosage_strength: str
    form: str
    verification_status: str
    digital_signature_hash: str
    created_at: datetime


class PharmacyVerifyRequest(Strict):
    decision: Literal["verify", "flag"]
    override_interactions: bool = False
    note: str | None = Field(default=None, max_length=1000)


class AdherenceLogIn(Strict):
    schedule_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    scheduled_for: datetime
    status: Literal["taken", "skipped", "snoozed"]

    model_config = ConfigDict(strict=False, extra="forbid")


class AdherenceOut(Lenient):
    id: uuid.UUID
    schedule_id: uuid.UUID
    patient_id: uuid.UUID
    scheduled_for: datetime
    actioned_at: datetime | None
    status: str
    logged_by_user_id: uuid.UUID | None
    escalation_sent: bool


class DDIAlert(Lenient):
    drug_a: str
    drug_b: str
    severity: Literal["contraindicated", "major", "moderate", "allergy"]
    mechanism: str
    clinical_guidance: str
    source_reference: str


# ── Emergency / audit ────────────────────────────────────────────────────────
class BreakGlassRequest(Strict):
    patient_id: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")
    clinical_justification: str = Field(min_length=30, max_length=2000)


class EmergencySnapshot(Lenient):
    session_id: uuid.UUID
    patient_id: uuid.UUID
    expires_at: datetime
    blood_group: str | None
    allergies: list[str]
    chronic_conditions: list[str]
    active_medications: list[MedicationOut]


class BreakGlassReview(Strict):
    review_notes: str = Field(min_length=10, max_length=2000)


class AuditChainResult(Lenient):
    is_valid: bool
    rows_checked: int
    first_broken_seq: int | None
    reason: str
    head_seq: int | None
    head_hash: str | None
    verified_at: datetime


# ── RAG ──────────────────────────────────────────────────────────────────────
class RagQueryRequest(Strict):
    question: str = Field(min_length=3, max_length=2000)
    patient_id: str | None = Field(default=None, pattern=r"^[0-9a-fA-F-]{36}$")


class KBApprovalRequest(Strict):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=1000)


# ── Admin ────────────────────────────────────────────────────────────────────
class AdminUserOut(Lenient):
    id: uuid.UUID
    email_masked: str
    role: str
    is_active: bool
    totp_enabled: bool
    locked_until: datetime | None
    created_at: datetime


class AdminCreateUser(Strict):
    email: EmailStr
    role: RoleName


class AdminSetActive(Strict):
    is_active: bool


class AdminSetQuota(Strict):
    daily_tokens: int = Field(ge=0, le=5_000_000)
