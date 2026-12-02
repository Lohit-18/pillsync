"""Idempotent seed: 6 roles, one demo account per role (random strong passwords printed ONCE),
a demo patient profile + consents, DDI rules and pharmacist-approved sample monographs.

Runs as pillsync_owner (OWNER_DATABASE_URL):  python -m scripts.seed
Demo content is illustrative only and must be clinically validated before real use.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import string
import uuid
from datetime import UTC, date, datetime

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.crypto_service import create_patient_dek, get_crypto
from app.core.security import hash_password
from app.models.models import (
    ConsentGrant,
    DDIInteractionRule,
    DosageSchedule,
    MedicalDocumentChunk,
    Medication,
    PatientProfile,
    Role,
    User,
)
from app.repositories.audit_repository import write_audit
from app.services.ml_providers import get_embedder
from app.services.rag_service import chunk_approval_signature, chunk_page

ROLE_PERMISSIONS: dict[str, dict] = {
    "patient": {"self": ["profile:rw", "adherence:rw", "rag:query", "consent:manage", "erasure"]},
    "caregiver": {"consented": ["meds:r", "adherence:rw", "rag:query"], "mfa": True},
    "clinician": {"consented": ["meds:rw", "adherence:r", "rag:query"], "break_glass": True, "mfa": True},
    "pharmacist": {"consented": ["meds:verify", "allergies:r"], "global_kb": ["ingest", "moderate"], "mfa": True},
    "super_admin": {"platform": ["users:manage", "quotas", "metrics:aggregate"], "phi": False, "mfa": True},
    "compliance_auditor": {"audit": ["read", "verify", "review_break_glass"], "phi": False, "mfa": True},
}

DEMO_USERS: list[tuple[str, str]] = [
    ("patient", "patient.demo@pillsync.example"),
    ("patient", "patient2.demo@pillsync.example"),
    ("caregiver", "caregiver.demo@pillsync.example"),
    ("clinician", "clinician.demo@pillsync.example"),
    ("pharmacist", "pharmacist.demo@pillsync.example"),
    ("pharmacist", "pharmacist2.demo@pillsync.example"),
    ("super_admin", "admin.demo@pillsync.example"),
    ("compliance_auditor", "auditor.demo@pillsync.example"),
]

# (drug_a, drug_b, severity, mechanism, guidance) — canonical order enforced below.
DDI_RULES: list[tuple[str, str, str, str, str]] = [
    ("warfarin", "aspirin", "major", "Additive anticoagulant and antiplatelet effects.",
     "Avoid unless specifically indicated; if co-prescribed, monitor INR and for bleeding."),
    ("sildenafil", "nitroglycerin", "contraindicated", "Potentiated nitric-oxide mediated vasodilation.",
     "Do not co-administer; risk of severe hypotension."),
    ("simvastatin", "clarithromycin", "contraindicated", "Strong CYP3A4 inhibition raises statin exposure.",
     "Suspend simvastatin during clarithromycin therapy; risk of myopathy/rhabdomyolysis."),
    ("atorvastatin", "clarithromycin", "major", "CYP3A4 inhibition raises statin exposure.",
     "Limit atorvastatin dose or suspend; monitor for muscle symptoms."),
    ("clopidogrel", "omeprazole", "moderate", "CYP2C19 inhibition reduces clopidogrel activation.",
     "Prefer pantoprazole if a PPI is required."),
    ("lisinopril", "spironolactone", "major", "Both agents raise serum potassium.",
     "Monitor potassium and renal function closely; avoid in renal impairment."),
    ("methotrexate", "trimethoprim", "major", "Additive antifolate effects.",
     "Avoid combination; risk of bone-marrow suppression."),
    ("fluoxetine", "tramadol", "major", "Serotonergic synergy; tramadol lowers seizure threshold.",
     "Avoid or use lowest doses with monitoring for serotonin toxicity."),
    ("warfarin", "fluconazole", "major", "CYP2C9 inhibition increases warfarin exposure.",
     "Reduce warfarin dose empirically and monitor INR closely."),
    ("digoxin", "amiodarone", "major", "P-glycoprotein inhibition increases digoxin levels.",
     "Reduce digoxin dose (often by ~50%) and monitor levels."),
    ("linezolid", "sertraline", "contraindicated", "Linezolid is a reversible MAO inhibitor.",
     "Avoid; risk of serotonin syndrome."),
    ("tizanidine", "ciprofloxacin", "contraindicated", "CYP1A2 inhibition markedly raises tizanidine levels.",
     "Do not co-administer; risk of hypotension and sedation."),
    ("theophylline", "ciprofloxacin", "major", "CYP1A2 inhibition raises theophylline levels.",
     "Monitor theophylline levels; consider an alternative antibiotic."),
    ("metformin", "contrast-iodinated", "moderate", "Contrast-induced nephropathy may cause metformin accumulation.",
     "Hold metformin around iodinated contrast in at-risk patients; check renal function."),
]

MONOGRAPHS: dict[str, str] = {
    "metformin_sample_monograph.txt": (
        "Metformin (sample educational monograph). Metformin is a biguanide used for type 2 diabetes. "
        "It lowers hepatic glucose production and improves insulin sensitivity. Common starting dose is 500 mg "
        "once or twice daily with meals, titrated as tolerated. Gastrointestinal upset is the most common adverse "
        "effect and is reduced by taking doses with food. Lactic acidosis is rare but serious; risk rises with "
        "significant renal impairment. Renal function should be checked before starting and periodically. "
        "Metformin should be held around procedures using iodinated contrast in at-risk patients."
    ),
    "warfarin_sample_monograph.txt": (
        "Warfarin (sample educational monograph). Warfarin is a vitamin K antagonist anticoagulant. "
        "Dosing is individualised to a target INR, commonly 2.0 to 3.0. Many drugs interact with warfarin, "
        "including antiplatelet agents, azole antifungals and some antibiotics. Patients should keep vitamin K "
        "intake consistent and report unusual bruising or bleeding. Regular INR monitoring is essential."
    ),
    "metronidazole_sample_monograph.txt": (
        "Metronidazole (sample educational monograph). Metronidazole is a nitroimidazole antimicrobial used for "
        "anaerobic and protozoal infections. A typical regimen is 500 mg two or three times daily depending on "
        "the indication. Alcohol should be avoided during therapy and for at least three days afterwards. "
        "Metronidazole can enhance the effect of warfarin."
    ),
}

_ALPHABET = string.ascii_letters + string.digits + "!@#%^*-_=+"


def strong_password() -> str:
    while True:
        pw = "".join(secrets.choice(_ALPHABET) for _ in range(20))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


async def seed(session: AsyncSession) -> dict[str, str]:
    for name, perms in ROLE_PERMISSIONS.items():
        await session.execute(
            insert(Role).values(name=name, permissions=perms).on_conflict_do_update(
                index_elements=[Role.name], set_={"permissions": perms}
            )
        )
    role_ids = {r.name: r.id for r in (await session.execute(select(Role))).scalars()}

    created: dict[str, str] = {}
    users: dict[str, uuid.UUID] = {}
    for role, email in DEMO_USERS:
        existing = (await session.execute(select(User.id).where(User.email == email))).scalar_one_or_none()
        if existing:
            users[email] = existing
            continue
        pw = strong_password()
        u = User(email=email, hashed_password=hash_password(pw), role_id=role_ids[role])
        session.add(u)
        await session.flush()
        users[email] = u.id
        created[email] = pw

    for a, b, sev, mech, guide in DDI_RULES:
        a, b = sorted((a.lower(), b.lower()))
        await session.execute(
            insert(DDIInteractionRule).values(
                drug_a_generic=a, drug_b_generic=b, severity=sev, mechanism=mech, clinical_guidance=guide,
                source_reference="Product labelling / standard interaction compendia — verify against current label",
            ).on_conflict_do_nothing(constraint="uq_ddi_pair")
        )

    patient = users["patient.demo@pillsync.example"]
    clinician = users["clinician.demo@pillsync.example"]
    caregiver = users["caregiver.demo@pillsync.example"]
    pharmacist = users["pharmacist.demo@pillsync.example"]
    pharmacist2 = users["pharmacist2.demo@pillsync.example"]

    for pid, name, allergies, conditions in (
        (patient, "Demo Patient", ["penicillin"], ["type 2 diabetes", "atrial fibrillation"]),
        (users["patient2.demo@pillsync.example"], "Second Demo Patient", [], ["hypertension"]),
    ):
        has_profile = (await session.execute(select(PatientProfile.id).where(PatientProfile.user_id == pid))).first()
        if has_profile:
            continue
        dek = await create_patient_dek(session, pid)
        crypto = get_crypto()
        session.add(PatientProfile(
            user_id=pid,
            full_name_enc=crypto.encrypt_field(dek, pid, "full_name", name),
            phone_enc=crypto.encrypt_field(dek, pid, "phone", "+91 98765 43210"),
            blood_group="B+",
            allergies=allergies,
            chronic_conditions=conditions,
            preferred_language="en",
        ))

    has_consent = (await session.execute(select(ConsentGrant.id).where(ConsentGrant.patient_id == patient))).first()
    if not has_consent:
        now = datetime.now(UTC)
        for grantee, role, scope in (
            (caregiver, "caregiver", ["view_adherence", "view_meds", "log_adherence", "rag_query"]),
            (clinician, "clinician", ["prescribe", "view_adherence", "view_meds", "view_profile", "rag_query"]),
            (pharmacist, "pharmacist", ["verify_meds", "view_meds"]),
        ):
            session.add(ConsentGrant(patient_id=patient, grantee_user_id=grantee, grantee_role=role,
                                     purpose_scope=scope, status="active", granted_at=now))
        await session.flush()
        for generic, brand, strength in (("metformin", "Glycomet", "500 mg"), ("warfarin", "Warf", "5 mg")):
            med = Medication(patient_id=patient, prescribed_by_clinician_id=clinician,
                             verified_by_pharmacist_id=pharmacist, drug_name=brand, generic_name=generic,
                             dosage_strength=strength, form="tablet", verification_status="verified",
                             digital_signature_hash=hashlib.sha256(f"seed:{generic}".encode()).hexdigest())
            session.add(med)
            await session.flush()
            session.add(DosageSchedule(medication_id=med.id, patient_id=patient, cron_expression="0 9,21 * * *",
                                       timezone="Asia/Kolkata", with_food=True, start_date=date.today()))

    has_kb = (await session.execute(select(MedicalDocumentChunk.id).where(MedicalDocumentChunk.is_global_kb))).first()
    if not has_kb:
        embedder = get_embedder()
        for filename, body in MONOGRAPHS.items():
            doc_id = uuid.uuid4()
            pieces = chunk_page(body, embedder.count_tokens)
            vectors = await embedder.embed_documents(pieces)
            for idx, (content, vec) in enumerate(zip(pieces, vectors, strict=True)):
                chunk_id = uuid.uuid4()
                sha = hashlib.sha256(content.encode()).hexdigest()
                session.add(MedicalDocumentChunk(
                    id=chunk_id, document_id=doc_id, patient_id=None, is_global_kb=True,
                    uploaded_by_user_id=pharmacist, approval_status="approved", source_filename=filename,
                    page_number=1, chunk_index=idx, content=content, content_sha256=sha, embedding=vec,
                    metadata_={"approved_by": str(pharmacist2), "approved_at": datetime.now(UTC).isoformat(),
                               "approval_sig": chunk_approval_signature(chunk_id, sha, pharmacist2),
                               "seed": True},
                ))
    await session.flush()
    await write_audit(session, actor_id=None, actor_role="system", action="SEED_APPLIED", resource_type="database",
                      payload={"new_accounts": len(created)})
    return created


async def main() -> None:
    url = os.environ.get("OWNER_DATABASE_URL")
    if not url:
        raise SystemExit("OWNER_DATABASE_URL is required")
    engine = create_async_engine(url, poolclass=NullPool)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        async with session.begin():
            await session.execute(text("SELECT set_config('app.current_role', 'system', true)"))
            created = await seed(session)
    await engine.dispose()
    if created:
        print("\n=== PillSync demo credentials (shown ONCE — store them in a password manager) ===")
        for email, pw in created.items():
            print(f"  {email:<38} {pw}")
        print("Staff roles must enrol TOTP on first login.\n")
    else:
        print("Seed already applied; no new accounts created.")


if __name__ == "__main__":
    asyncio.run(main())
