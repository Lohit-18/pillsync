"""Clinical RAG endpoints: secure ingestion, KB moderation, SSE question answering."""
from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuditLogger,
    Principal,
    get_audit,
    get_db,
    get_principal,
    require_roles,
    resolve_patient_access,
)
from app.core.config import get_settings
from app.core.database import rls_session
from app.core.redis_client import RateLimitExceeded, get_redis, sliding_window_hit
from app.middleware.request_context import current_request_meta
from app.models.models import MedicalDocumentChunk
from app.repositories.audit_repository import write_audit_independent
from app.schemas.api import KBApprovalRequest, RagQueryRequest
from app.services.rag_service import (
    MAX_UPLOAD_BYTES,
    GuardrailViolation,
    IngestionError,
    ingest_document,
    moderate_global_document,
    prepare_query,
    stream_answer,
)

router = APIRouter(prefix="/rag", tags=["rag"])


async def _read_limited(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "file exceeds 10 MB")
    return data


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
async def ingest(
    file: UploadFile = File(...),
    scope: Literal["personal", "global"] = Form("personal"),
    patient_id: str | None = Form(default=None, pattern=r"^[0-9a-fA-F-]{36}$"),
    principal: Principal = Depends(require_roles("patient", "caregiver", "pharmacist")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    if scope == "global":
        if principal.role != "pharmacist":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "only pharmacists may contribute to the global KB")
        target = None
    else:
        if principal.role == "pharmacist":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "pharmacists upload to the global KB only")
        target = principal.user_id if principal.role == "patient" else (uuid.UUID(patient_id) if patient_id else None)
        if target is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "patient_id is required")
        if await resolve_patient_access(session, principal, target, "rag_query", allow_break_glass=False) is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "no rag_query consent for this patient")
    data = await _read_limited(file)
    try:
        result = await ingest_document(session, principal, data=data, filename=file.filename or "document",
                                       patient_id=target, is_global_kb=scope == "global")
    except IngestionError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    await audit("RAG_DOCUMENT_INGESTED", "document", result.document_id,
                {"scope": scope, "patient_id": str(target) if target else None, "chunks": result.chunks,
                 "pages": result.pages, "document_sha256": result.document_sha256,
                 "injection_flagged_chunks": result.injection_flagged_chunks})
    return {
        "document_id": str(result.document_id),
        "chunks": result.chunks,
        "pages": result.pages,
        "approval_status": result.approval_status,
        "document_sha256": result.document_sha256,
        "injection_flagged_chunks": result.injection_flagged_chunks,
    }


@router.get("/documents")
async def list_documents(
    patient_id: str | None = None,
    principal: Principal = Depends(require_roles("patient", "caregiver", "clinician", "pharmacist")),
    session: AsyncSession = Depends(get_db),
) -> list[dict]:
    """RLS decides visibility; this only groups chunk rows into documents."""
    q = (
        select(
            MedicalDocumentChunk.document_id,
            func.min(MedicalDocumentChunk.source_filename).label("filename"),
            func.bool_or(MedicalDocumentChunk.is_global_kb).label("is_global_kb"),
            func.min(MedicalDocumentChunk.approval_status).label("approval_status"),
            func.count().label("chunks"),
            func.max(MedicalDocumentChunk.page_number).label("pages"),
            func.min(MedicalDocumentChunk.created_at).label("created_at"),
        )
        .group_by(MedicalDocumentChunk.document_id)
        .order_by(func.min(MedicalDocumentChunk.created_at).desc())
        .limit(200)
    )
    if patient_id:
        q = q.where(MedicalDocumentChunk.patient_id == uuid.UUID(patient_id))
    rows = (await session.execute(q)).all()
    return [
        {"document_id": str(r.document_id), "filename": r.filename, "is_global_kb": r.is_global_kb,
         "approval_status": r.approval_status, "chunks": r.chunks, "pages": r.pages,
         "created_at": r.created_at.isoformat()}
        for r in rows
    ]


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    document_id: uuid.UUID,
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> None:
    res = await session.execute(
        delete(MedicalDocumentChunk)
        .where(MedicalDocumentChunk.document_id == document_id, MedicalDocumentChunk.patient_id == principal.user_id)
        .returning(MedicalDocumentChunk.id)
    )
    n = len(res.all())
    if n == 0:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "document not found")
    await audit("RAG_DOCUMENT_DELETED", "document", document_id, {"chunks": n})


@router.get("/kb/pending")
async def pending_kb(
    principal: Principal = Depends(require_roles("pharmacist")),
    session: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await session.execute(
            select(MedicalDocumentChunk)
            .where(MedicalDocumentChunk.is_global_kb.is_(True),
                   MedicalDocumentChunk.approval_status == "pending_pharmacist")
            .order_by(MedicalDocumentChunk.document_id, MedicalDocumentChunk.chunk_index)
        )
    ).scalars().all()
    docs: dict[uuid.UUID, dict] = {}
    for c in rows:
        d = docs.setdefault(c.document_id, {
            "document_id": str(c.document_id), "filename": c.source_filename,
            "uploaded_by_self": c.uploaded_by_user_id == principal.user_id,
            "chunks": 0, "injection_flagged_chunks": 0, "preview": c.content[:500],
        })
        d["chunks"] += 1
        d["injection_flagged_chunks"] += int((c.metadata_ or {}).get("injection_score", 0) >= 5)
    return list(docs.values())


@router.post("/kb/{document_id}/moderate")
async def moderate(
    document_id: uuid.UUID,
    body: KBApprovalRequest,
    principal: Principal = Depends(require_roles("pharmacist")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    try:
        result = await moderate_global_document(session, principal, document_id, body.decision)
    except IngestionError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except GuardrailViolation as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    await audit("KB_DOCUMENT_MODERATED", "document", document_id,
                {"decision": body.decision, "manifest_sha256": result["manifest_sha256"], "chunks": result["chunks"]},
                severity="warning" if body.decision == "approved" else "info")
    return result


@router.post("/query")
async def query(body: RagQueryRequest, principal: Principal = Depends(get_principal)) -> StreamingResponse:
    if principal.role in ("super_admin", "compliance_auditor"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "RAG is not available to this role")
    try:
        await sliding_window_hit(get_redis(), f"rag:{principal.user_id}", get_settings().rag_rate_limit_per_min, 60)
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded",
                            headers={"Retry-After": str(exc.retry_after)}) from exc

    if principal.role == "patient":
        patient_id: uuid.UUID | None = principal.user_id
    elif body.patient_id:
        patient_id = uuid.UUID(body.patient_id)
    else:
        patient_id = None  # clinicians/pharmacists may query the approved global KB only

    meta = current_request_meta()
    # LLM03/LLM06: the retrieval transaction is READ ONLY — nothing in this path can mutate data.
    async with rls_session(principal.user_id, principal.role, read_only=True) as session:
        if patient_id is not None and principal.role != "patient":
            if await resolve_patient_access(session, principal, patient_id, "rag_query", allow_break_glass=False) is None:
                denied = True
            else:
                denied = False
        else:
            denied = False
        if not denied:
            try:
                prepared = await prepare_query(session, principal, body.question, patient_id, meta.request_id)
            except GuardrailViolation as exc:
                await write_audit_independent(actor_id=principal.user_id, actor_role=principal.role,
                                              action="PROMPT_INJECTION_BLOCKED", resource_type="rag_query",
                                              severity="warning", payload={"request_id": meta.request_id})
                raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if denied:
        await write_audit_independent(actor_id=principal.user_id, actor_role=principal.role, action="BOLA_DENIED",
                                      resource_type="patient", resource_id=patient_id, severity="warning",
                                      payload={"purpose": "rag_query"})
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no rag_query consent for this patient")

    return StreamingResponse(
        stream_answer(prepared, principal),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
