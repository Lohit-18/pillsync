"""Deterministic drug–drug interaction and allergy guardrail (runs BEFORE any LLM synthesis).

The LLM never decides whether an interaction exists: these SQL results are injected into the
SSE stream as mandatory alert cards regardless of what the model generates (LLM09 misinformation).
"""
from __future__ import annotations

import itertools
import re
import uuid
from dataclasses import dataclass

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import Medication, PatientProfile
from app.schemas.api import DDIAlert

SEVERITY_ORDER = {"contraindicated": 0, "allergy": 0, "major": 1, "moderate": 2}
ACTIVE_STATUSES = ("pending_pharmacy", "verified", "flagged_interaction")

# Minimal class map so an allergy recorded as a class name catches member drugs.
ALLERGY_CLASS_MEMBERS: dict[str, frozenset[str]] = {
    "penicillin": frozenset({"amoxicillin", "ampicillin", "penicillin", "piperacillin", "cloxacillin"}),
    "sulfa": frozenset({"sulfamethoxazole", "sulfasalazine", "sulfadiazine"}),
    "nsaid": frozenset({"ibuprofen", "naproxen", "diclofenac", "aspirin", "ketorolac", "celecoxib"}),
    "statin": frozenset({"atorvastatin", "simvastatin", "rosuvastatin", "pravastatin"}),
    "cephalosporin": frozenset({"cephalexin", "ceftriaxone", "cefuroxime", "cefixime"}),
}


@dataclass(frozen=True)
class ClinicalContext:
    patient_id: uuid.UUID
    active_generics: list[str]
    active_medications: list[dict]
    allergies: list[str]
    chronic_conditions: list[str]
    preferred_language: str


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip().lower())


async def load_clinical_context(session: AsyncSession, patient_id: uuid.UUID) -> ClinicalContext:
    meds = (
        await session.execute(
            select(Medication).where(
                Medication.patient_id == patient_id, Medication.verification_status.in_(ACTIVE_STATUSES)
            )
        )
    ).scalars().all()
    profile = (
        await session.execute(select(PatientProfile).where(PatientProfile.user_id == patient_id))
    ).scalar_one_or_none()
    return ClinicalContext(
        patient_id=patient_id,
        active_generics=sorted({_norm(m.generic_name) for m in meds}),
        active_medications=[
            {"drug_name": m.drug_name, "generic_name": m.generic_name, "dosage_strength": m.dosage_strength,
             "form": m.form, "status": m.verification_status}
            for m in meds
        ],
        allergies=[_norm(a) for a in (profile.allergies if profile else [])],
        chronic_conditions=list(profile.chronic_conditions if profile else []),
        preferred_language=profile.preferred_language if profile else "en",
    )


async def known_generic_vocabulary(session: AsyncSession) -> set[str]:
    rows = await session.execute(
        text("SELECT drug_a_generic FROM ddi_interaction_rules UNION SELECT drug_b_generic FROM ddi_interaction_rules")
    )
    return {r[0] for r in rows}


def extract_drug_mentions(question: str, vocabulary: set[str]) -> set[str]:
    q = question.lower()
    return {d for d in vocabulary if re.search(rf"(?<![a-z]){re.escape(d)}(?![a-z])", q)}


async def find_interactions(session: AsyncSession, generics: set[str]) -> list[DDIAlert]:
    names = sorted({_norm(g) for g in generics if g})
    if len(names) < 2:
        return []
    pairs = [(a, b) if a < b else (b, a) for a, b in itertools.combinations(names, 2)]
    rows = await session.execute(
        text(
            """
            SELECT r.drug_a_generic, r.drug_b_generic, r.severity, r.mechanism, r.clinical_guidance, r.source_reference
              FROM ddi_interaction_rules r
              JOIN unnest(CAST(:a AS text[]), CAST(:b AS text[])) AS p(a, b)
                ON r.drug_a_generic = p.a AND r.drug_b_generic = p.b
            """
        ),
        {"a": [p[0] for p in pairs], "b": [p[1] for p in pairs]},
    )
    alerts = [
        DDIAlert(drug_a=r[0], drug_b=r[1], severity=r[2], mechanism=r[3], clinical_guidance=r[4], source_reference=r[5])
        for r in rows
    ]
    return sorted(alerts, key=lambda a: SEVERITY_ORDER[a.severity])


def find_allergy_conflicts(generics: set[str], allergies: list[str]) -> list[DDIAlert]:
    alerts: list[DDIAlert] = []
    for drug in sorted({_norm(g) for g in generics}):
        for allergy in allergies:
            members = ALLERGY_CLASS_MEMBERS.get(allergy, frozenset({allergy}))
            if drug in members or drug == allergy:
                alerts.append(
                    DDIAlert(
                        drug_a=drug,
                        drug_b=f"allergy:{allergy}",
                        severity="allergy",
                        mechanism=f"Patient has a recorded allergy to '{allergy}'.",
                        clinical_guidance="Do not administer. Confirm allergy history and select an alternative agent.",
                        source_reference="Patient allergy record",
                    )
                )
    return alerts


async def safety_precheck(
    session: AsyncSession, ctx: ClinicalContext, question: str | None = None, candidate_generics: set[str] | None = None
) -> list[DDIAlert]:
    """All pairwise interactions among active meds + mentioned/candidate drugs, plus allergy conflicts."""
    mentioned: set[str] = set(candidate_generics or set())
    if question:
        mentioned |= extract_drug_mentions(question, await known_generic_vocabulary(session))
    universe = set(ctx.active_generics) | mentioned
    alerts = await find_interactions(session, universe)
    alerts += find_allergy_conflicts(universe, ctx.allergies)
    return sorted(alerts, key=lambda a: SEVERITY_ORDER[a.severity])
