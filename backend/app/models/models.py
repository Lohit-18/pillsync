"""SQLAlchemy 2.0 declarative models — the 12 PillSync tables.

Convention: every ``patient_id`` column references ``users.id`` of the patient (the Data Principal).
All timestamps are ``TIMESTAMPTZ`` stored in UTC.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Computed,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, TSVECTOR, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

EMBEDDING_DIM = 384


class Base(DeclarativeBase):
    pass


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()"))


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


# 1 ───────────────────────────────────────────────────────────────────────────
class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    permissions: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    __table_args__ = (
        CheckConstraint(
            "name IN ('patient','caregiver','clinician','pharmacist','super_admin','compliance_auditor')",
            name="ck_roles_name",
        ),
    )


# 2 ───────────────────────────────────────────────────────────────────────────
class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    totp_backup_codes: Mapped[list] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()


# 3 ───────────────────────────────────────────────────────────────────────────
class PatientEncryptionKey(Base):
    __tablename__ = "patient_encryption_keys"
    patient_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True
    )
    encrypted_dek: Mapped[bytes | None] = mapped_column(LargeBinary)  # NULL once shredded
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    is_shredded: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    rotated_at: Mapped[datetime] = _now()
    __table_args__ = (
        CheckConstraint("(is_shredded AND encrypted_dek IS NULL) OR (NOT is_shredded AND encrypted_dek IS NOT NULL)",
                        name="ck_dek_shred_state"),
    )


# 4 ───────────────────────────────────────────────────────────────────────────
class PatientProfile(Base):
    __tablename__ = "patient_profiles"
    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), unique=True, nullable=False
    )
    full_name_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    phone_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    address_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    emergency_contact_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    dob_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    blood_group: Mapped[str | None] = mapped_column(String(3))
    allergies: Mapped[list] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    chronic_conditions: Mapped[list] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    preferred_language: Mapped[str] = mapped_column(String(2), nullable=False, server_default=text("'en'"))
    updated_at: Mapped[datetime] = _now()
    __table_args__ = (
        CheckConstraint("preferred_language IN ('en','te','hi','ta')", name="ck_profile_lang"),
        CheckConstraint(
            "blood_group IS NULL OR blood_group IN ('A+','A-','B+','B-','AB+','AB-','O+','O-')",
            name="ck_profile_blood_group",
        ),
    )


# 5 ───────────────────────────────────────────────────────────────────────────
class ConsentGrant(Base):
    __tablename__ = "consent_grants"
    id: Mapped[uuid.UUID] = _uuid_pk()
    patient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    grantee_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    grantee_role: Mapped[str] = mapped_column(String(16), nullable=False)
    purpose_scope: Mapped[list] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False, server_default=text("'pending'"))
    invite_otp_hash: Mapped[str | None] = mapped_column(String(64))
    otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    otp_failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    granted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _now()
    __table_args__ = (
        CheckConstraint("grantee_role IN ('caregiver','clinician','pharmacist')", name="ck_consent_role"),
        CheckConstraint("status IN ('pending','active','revoked','expired')", name="ck_consent_status"),
        CheckConstraint("jsonb_typeof(purpose_scope) = 'array'", name="ck_consent_scope_array"),
        Index("ix_consent_active_lookup", "patient_id", "grantee_user_id", postgresql_where=text("status = 'active'")),
    )


# 6 ───────────────────────────────────────────────────────────────────────────
class BreakGlassSession(Base):
    __tablename__ = "break_glass_sessions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    clinician_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    patient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    granted_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reviewed_by_auditor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"))
    review_notes: Mapped[str | None] = mapped_column(Text)
    __table_args__ = (
        CheckConstraint("char_length(justification) >= 30", name="ck_bg_justification_len"),
        CheckConstraint("expires_at <= granted_at + interval '30 minutes'", name="ck_bg_max_30m"),
        Index("ix_bg_active", "clinician_id", "patient_id", "expires_at"),
    )


# 7 ───────────────────────────────────────────────────────────────────────────
class Medication(Base):
    __tablename__ = "medications"
    id: Mapped[uuid.UUID] = _uuid_pk()
    patient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    prescribed_by_clinician_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    verified_by_pharmacist_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"))
    drug_name: Mapped[str] = mapped_column(String(200), nullable=False)
    generic_name: Mapped[str] = mapped_column(String(200), nullable=False)
    rxnorm_code: Mapped[str | None] = mapped_column(String(20))
    dosage_strength: Mapped[str] = mapped_column(String(50), nullable=False)
    form: Mapped[str] = mapped_column(String(12), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'pending_pharmacy'"))
    digital_signature_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _now()
    __table_args__ = (
        CheckConstraint("form IN ('tablet','capsule','injection')", name="ck_med_form"),
        CheckConstraint(
            "verification_status IN ('pending_pharmacy','verified','flagged_interaction','discontinued')",
            name="ck_med_status",
        ),
    )


# 8 ───────────────────────────────────────────────────────────────────────────
class DosageSchedule(Base):
    __tablename__ = "dosage_schedules"
    id: Mapped[uuid.UUID] = _uuid_pk()
    medication_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("medications.id", ondelete="CASCADE"), nullable=False)
    patient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    cron_expression: Mapped[str] = mapped_column(String(100), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, server_default=text("'Asia/Kolkata'"))
    with_food: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    special_instructions: Mapped[str | None] = mapped_column(Text)
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date | None] = mapped_column(Date)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    __table_args__ = (CheckConstraint("end_date IS NULL OR end_date >= start_date", name="ck_sched_dates"),)


# 9 ───────────────────────────────────────────────────────────────────────────
class AdherenceLog(Base):
    __tablename__ = "adherence_logs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    schedule_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("dosage_schedules.id", ondelete="CASCADE"), nullable=False)
    patient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    scheduled_for: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actioned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(8), nullable=False)
    logged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"))
    escalation_sent: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    __table_args__ = (
        CheckConstraint("status IN ('taken','missed','skipped','snoozed')", name="ck_adh_status"),
        UniqueConstraint("schedule_id", "scheduled_for", name="uq_adh_dose"),
    )


# 10 ──────────────────────────────────────────────────────────────────────────
class DDIInteractionRule(Base):
    __tablename__ = "ddi_interaction_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    drug_a_generic: Mapped[str] = mapped_column(String(200), nullable=False)
    drug_b_generic: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    mechanism: Mapped[str] = mapped_column(Text, nullable=False)
    clinical_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    source_reference: Mapped[str] = mapped_column(Text, nullable=False)
    __table_args__ = (
        CheckConstraint("severity IN ('contraindicated','major','moderate')", name="ck_ddi_sev"),
        CheckConstraint("drug_a_generic = lower(drug_a_generic) AND drug_b_generic = lower(drug_b_generic)", name="ck_ddi_lower"),
        CheckConstraint("drug_a_generic < drug_b_generic", name="ck_ddi_canonical_order"),
        UniqueConstraint("drug_a_generic", "drug_b_generic", name="uq_ddi_pair"),
    )


# 11 ──────────────────────────────────────────────────────────────────────────
class MedicalDocumentChunk(Base):
    __tablename__ = "medical_document_chunks"
    id: Mapped[uuid.UUID] = _uuid_pk()
    document_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    patient_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    is_global_kb: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    uploaded_by_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    approval_status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'pending_pharmacist'"))
    source_filename: Mapped[str] = mapped_column(String(160), nullable=False)
    page_number: Mapped[int] = mapped_column(Integer, nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    search_tsv: Mapped[str] = mapped_column(
        TSVECTOR, Computed("to_tsvector('english', coalesce(content, ''))", persisted=True)
    )
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM), nullable=False)
    metadata_: Mapped[dict] = mapped_column("metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = _now()
    __table_args__ = (
        CheckConstraint("approval_status IN ('pending_pharmacist','approved','rejected')", name="ck_chunk_approval"),
        CheckConstraint("(is_global_kb AND patient_id IS NULL) OR (NOT is_global_kb AND patient_id IS NOT NULL)",
                        name="ck_chunk_tenancy"),
        UniqueConstraint("document_id", "chunk_index", name="uq_chunk_doc_idx"),
        Index(
            "ix_chunks_embedding_hnsw",
            "embedding",
            postgresql_using="hnsw",
            postgresql_with={"m": 16, "ef_construction": 64},
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
        Index("ix_chunks_search_tsv_gin", "search_tsv", postgresql_using="gin"),
        Index("ix_chunks_global_approved", "is_global_kb", "approval_status"),
    )


# 12 ──────────────────────────────────────────────────────────────────────────
class AuditLog(Base):
    __tablename__ = "audit_logs"
    seq_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(8), nullable=False, server_default=text("'info'"))
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64))
    ip_address: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(512))
    request_id: Mapped[str | None] = mapped_column(String(64))
    payload_summary: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = _now()
    __table_args__ = (CheckConstraint("severity IN ('info','warning','high','critical')", name="ck_audit_sev"),)
