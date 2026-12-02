"""AES-256-GCM envelope encryption with per-patient DEKs and DPDP/HIPAA crypto-shredding.

Wire format of every ciphertext:  b"\\x01" ‖ nonce(12) ‖ ciphertext‖tag(16)
AAD binds each ciphertext to its owner and purpose so blobs cannot be swapped between
rows/patients/fields (a ciphertext copied into another column fails authentication).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.models import (
    ConsentGrant,
    MedicalDocumentChunk,
    PatientEncryptionKey,
    PatientProfile,
    User,
)

_FORMAT_V1 = b"\x01"
_NONCE_LEN = 12

PROFILE_ENCRYPTED_FIELDS: tuple[str, ...] = ("full_name", "phone", "address", "emergency_contact", "dob")


class CryptoError(Exception):
    """Ciphertext failed authentication or is malformed."""


class CryptoShreddedError(CryptoError):
    """The patient's DEK has been destroyed; their PHI is permanently unrecoverable."""


class EnvelopeCrypto:
    def __init__(self, kek: bytes, kek_version: int) -> None:
        if len(kek) != 32:
            raise ValueError("KEK must be 32 bytes (AES-256)")
        self._kek = AESGCM(kek)
        self.kek_version = kek_version

    # ── primitives ────────────────────────────────────────────────────────────
    @staticmethod
    def _seal(aead: AESGCM, plaintext: bytes, aad: bytes) -> bytes:
        nonce = secrets.token_bytes(_NONCE_LEN)
        return _FORMAT_V1 + nonce + aead.encrypt(nonce, plaintext, aad)

    @staticmethod
    def _open(aead: AESGCM, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < 1 + _NONCE_LEN + 16 or blob[:1] != _FORMAT_V1:
            raise CryptoError("malformed ciphertext")
        nonce, ct = blob[1 : 1 + _NONCE_LEN], blob[1 + _NONCE_LEN :]
        try:
            return aead.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CryptoError("ciphertext authentication failed") from exc

    # ── DEK wrapping ─────────────────────────────────────────────────────────
    def wrap_dek(self, patient_id: uuid.UUID, dek: bytes) -> bytes:
        return self._seal(self._kek, dek, f"dek:{patient_id}:{self.kek_version}".encode())

    def unwrap_dek(self, patient_id: uuid.UUID, wrapped: bytes, key_version: int) -> bytes:
        return self._open(self._kek, wrapped, f"dek:{patient_id}:{key_version}".encode())

    # ── field encryption under a patient DEK ─────────────────────────────────
    def encrypt_field(self, dek: bytes, patient_id: uuid.UUID, field: str, value: str | None) -> bytes | None:
        if value is None:
            return None
        return self._seal(AESGCM(dek), value.encode("utf-8"), f"{patient_id}:{field}".encode())

    def decrypt_field(self, dek: bytes, patient_id: uuid.UUID, field: str, blob: bytes | None) -> str | None:
        if blob is None:
            return None
        return self._open(AESGCM(dek), blob, f"{patient_id}:{field}".encode()).decode("utf-8")

    # ── system secrets (TOTP seeds) directly under the KEK ───────────────────
    def encrypt_system(self, purpose: str, owner_id: uuid.UUID, value: str) -> bytes:
        return self._seal(self._kek, value.encode(), f"system:{purpose}:{owner_id}".encode())

    def decrypt_system(self, purpose: str, owner_id: uuid.UUID, blob: bytes) -> str:
        return self._open(self._kek, blob, f"system:{purpose}:{owner_id}".encode()).decode()


@lru_cache
def get_crypto() -> EnvelopeCrypto:
    s = get_settings()
    return EnvelopeCrypto(s.master_kek, s.master_kek_version)


# ── DEK lifecycle ────────────────────────────────────────────────────────────
async def create_patient_dek(session: AsyncSession, patient_id: uuid.UUID) -> bytes:
    crypto = get_crypto()
    dek = AESGCM.generate_key(bit_length=256)
    session.add(
        PatientEncryptionKey(
            patient_id=patient_id,
            encrypted_dek=crypto.wrap_dek(patient_id, dek),
            key_version=crypto.kek_version,
            is_shredded=False,
        )
    )
    await session.flush()
    return dek


async def load_patient_dek(session: AsyncSession, patient_id: uuid.UUID) -> bytes:
    row = (
        await session.execute(select(PatientEncryptionKey).where(PatientEncryptionKey.patient_id == patient_id))
    ).scalar_one_or_none()
    if row is None:
        raise CryptoError("no DEK provisioned for patient")
    if row.is_shredded or row.encrypted_dek is None:
        raise CryptoShreddedError(f"patient {patient_id} has been crypto-shredded")
    return get_crypto().unwrap_dek(patient_id, row.encrypted_dek, row.key_version)


async def rotate_kek_wrapping(session: AsyncSession, patient_id: uuid.UUID) -> None:
    """Re-wrap an existing DEK under the current KEK version (KEK rotation; PHI untouched)."""
    row = (
        await session.execute(
            select(PatientEncryptionKey).where(PatientEncryptionKey.patient_id == patient_id).with_for_update()
        )
    ).scalar_one()
    if row.is_shredded or row.encrypted_dek is None:
        raise CryptoShreddedError("cannot rotate a shredded key")
    crypto = get_crypto()
    dek = crypto.unwrap_dek(patient_id, row.encrypted_dek, row.key_version)
    row.encrypted_dek = crypto.wrap_dek(patient_id, dek)
    row.key_version = crypto.kek_version
    row.rotated_at = datetime.now(UTC)
    await session.flush()


@dataclass(frozen=True)
class ErasureCertificate:
    certificate_id: str
    patient_id: str
    erased_at: str
    dek_key_version: int
    chunks_purged: int
    consents_revoked: int
    profile_fields_nulled: list[str]
    digest: str

    def as_payload(self) -> dict:
        return {
            "certificate_id": self.certificate_id,
            "patient_id": self.patient_id,
            "erased_at": self.erased_at,
            "dek_key_version": self.dek_key_version,
            "chunks_purged": self.chunks_purged,
            "consents_revoked": self.consents_revoked,
            "profile_fields_nulled": self.profile_fields_nulled,
            "legal_basis": "DPDP Act 2023 s.12(3) right to erasure; HIPAA 45 CFR 164.310(d)(2)(i) disposal",
            "digest": self.digest,
        }


async def shred_patient_data(session: AsyncSession, patient_id: uuid.UUID) -> ErasureCertificate:
    """Crypto-shred a patient. Must run inside the caller's transaction (atomic with the audit entry).

    1. Destroy the wrapped DEK → every *_enc blob becomes permanently undecryptable.
    2. Purge personal RAG chunks (plaintext copies of PHI).
    3. Anonymise plaintext clinical columns on the profile.
    4. Revoke all consents, deactivate and pseudonymise the account.
    The caller writes the returned certificate to the hash-chained audit ledger.
    """
    key = (
        await session.execute(
            select(PatientEncryptionKey).where(PatientEncryptionKey.patient_id == patient_id).with_for_update()
        )
    ).scalar_one_or_none()
    if key is None:
        raise CryptoError("no DEK provisioned for patient")
    if key.is_shredded:
        raise CryptoShreddedError("patient already shredded")
    key_version = key.key_version
    await session.execute(
        update(PatientEncryptionKey)
        .where(PatientEncryptionKey.patient_id == patient_id)
        .values(encrypted_dek=None, is_shredded=True, rotated_at=datetime.now(UTC))
    )

    purged = await session.execute(
        delete(MedicalDocumentChunk)
        .where(MedicalDocumentChunk.patient_id == patient_id, MedicalDocumentChunk.is_global_kb.is_(False))
        .returning(MedicalDocumentChunk.id)
    )
    chunks_purged = len(purged.all())

    nulled = [f"{f}_enc" for f in PROFILE_ENCRYPTED_FIELDS] + ["blood_group", "allergies", "chronic_conditions"]
    await session.execute(
        update(PatientProfile)
        .where(PatientProfile.user_id == patient_id)
        .values(
            full_name_enc=None,
            phone_enc=None,
            address_enc=None,
            emergency_contact_enc=None,
            dob_enc=None,
            blood_group=None,
            allergies=[],
            chronic_conditions=[],
            updated_at=datetime.now(UTC),
        )
    )

    now = datetime.now(UTC)
    revoked = await session.execute(
        update(ConsentGrant)
        .where(ConsentGrant.patient_id == patient_id, ConsentGrant.status.in_(("pending", "active")))
        .values(status="revoked", revoked_at=now, invite_otp_hash=None)
        .returning(ConsentGrant.id)
    )
    consents_revoked = len(revoked.all())

    pseudo = hashlib.sha256(f"erased:{patient_id}".encode()).hexdigest()[:24]
    await session.execute(
        update(User)
        .where(User.id == patient_id)
        .values(
            email=f"erased-{pseudo}@invalid.pillsync",
            hashed_password="!erased",
            is_active=False,
            totp_secret_enc=None,
            totp_enabled=False,
            totp_backup_codes=[],
        )
    )

    body = {
        "patient_id": str(patient_id),
        "erased_at": now.isoformat(),
        "dek_key_version": key_version,
        "chunks_purged": chunks_purged,
        "consents_revoked": consents_revoked,
        "profile_fields_nulled": nulled,
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return ErasureCertificate(certificate_id=str(uuid.uuid4()), digest=digest, **body)
