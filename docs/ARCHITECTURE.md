# PillSync v3.0 — System Architecture & Zero-Trust Threat Model

## 1. Request data flow

```
 Browser (React 19 SPA)
   │  HttpOnly cookies: ps_at (15m RS256 JWT, Path=/api)  ps_rt (7d opaque, Path=/api/v1/auth)
   │  Header: X-Requested-With: PillSync  (CSRF guard)   X-Request-ID: uuid
   ▼
 ┌──────────────────────────── FastAPI (ASGI, uvicorn) ─────────────────────────────┐
 │ RequestContextMiddleware → SecurityHeadersMiddleware → CSRFHeaderMiddleware       │
 │        │                                                                          │
 │        ▼                                                                          │
 │ get_principal()  ── verify RS256 (kid) · aud/iss/exp · jti denylist (Redis)       │
 │        │          ── user active? · role needs TOTP → amr ∋ "totp"                │
 │        ▼                                                                          │
 │ require_roles()  (RBAC)  →  require_patient_access(purpose) (ABAC / BOLA)         │
 │        │                   self │ consent_grants(status=active, purpose∈scope)    │
 │        │                        │ break_glass_sessions(expires_at > now())        │
 │        ▼                                                                          │
 │ get_db() ── BEGIN; set_config('app.current_user_id', uid, true);                  │
 │             set_config('app.current_role', role, true)                            │
 └────────┼──────────────────────────────────────────────────────────────────────────┘
          ▼
 ┌──────────────── PostgreSQL 17 + pgvector (connect as pillsync_app, NOBYPASSRLS) ──┐
 │ RLS policies on patient_profiles · medications · adherence_logs ·                 │
 │ medical_document_chunks · audit_logs  →  app_can_access_patient(pid, purpose)     │
 │ audit_logs: BEFORE INSERT hash-chain trigger · UPDATE/DELETE/TRUNCATE blocked     │
 └───────────────────────────────────────────────────────────────────────────────────┘
          ▲                                     ▲
     Redis 7: refresh-token families,      Anthropic Messages API (PII-scrubbed prompts only)
     TOTP replay cache, jti denylist,
     sliding-window limits, LLM budgets, WS pub/sub
```

## 2. Authorization boundaries (BOLA defense in depth)

```
             Layer 1: FastAPI dependency                 Layer 2: PostgreSQL RLS
             ───────────────────────────                 ───────────────────────
 patient     patient_id == principal.id                  user_id/patient_id = app.current_user_id
 caregiver   active consent ∧ purpose ∈ scope            app_can_access_patient(pid,'view_meds'|…)
 clinician   active consent ∨ break-glass (≤30m, R/O)    same fn — break_glass_sessions checked in SQL
 pharmacist  active consent (verify/DDI)                 same fn + global KB moderation policies
 super_admin no PHI route                                no policy ⇒ zero rows (PHI-blinded)
 auditor     audit routes only                           audit_logs SELECT only when role=auditor
```
A bug that skips Layer 1 still returns zero rows from Layer 2 — this is asserted by
`tests/test_security_suite.py::test_rls_blocks_cross_tenant_even_without_app_checks`.

## 3. Envelope encryption & crypto-shredding

```
 MASTER_KEK (env/KMS, 32B) ──AES-256-GCM wrap(AAD="dek:{patient}:{ver}")──► patient_encryption_keys.encrypted_dek
                                                                                  │ unwrap per request
                                                                                  ▼
 PHI field ──AES-256-GCM(DEK, nonce96, AAD="{patient}:{field}")──► v1‖nonce‖ct+tag  (BYTEA *_enc columns)

 shred_patient_data(pid):
   1. encrypted_dek := NULL, is_shredded := TRUE   ← ciphertext now mathematically unrecoverable
   2. DELETE medical_document_chunks WHERE patient_id = pid AND NOT is_global_kb
   3. patient_profiles: *_enc := NULL, allergies/conditions := '[]', blood_group := NULL
   4. consent_grants → revoked; user deactivated; email → erased-<sha256>@invalid
   5. audit_logs ← DPDP_ERASURE_CERTIFICATE {certificate_id, artefact digests}  (hash-chained)
```

## 4. Three-stage clinical hybrid RAG

```
 question ─► [Guard] rate limit 15/min · daily token budget · prompt-injection heuristics
     │
     ▼
 Stage 1  Deterministic safety (READ ONLY txn)
     active meds + allergies + conditions ──► ddi_interaction_rules pair lookup
     drug mentions in question             ──► allergy conflicts      ──► DDI alert cards (emitted FIRST)
     │
     ▼
 Stage 2  Tenant-isolated hybrid search (single CTE, RLS active)
     SET LOCAL hnsw.iterative_scan = strict_order; hnsw.ef_search = 100
     dense   : top-20  embedding <=> :q   (HNSW, cosine)
     lexical : top-20  ts_rank_cd(search_tsv, websearch_to_tsquery)
     filter  : (is_global_kb ∧ approved) ∨ (patient_id = :authorized ∧ ¬global)
     fuse    : RRF = 1/(60+r_dense) + 1/(60+r_lex)  → top-15 → SHA-256 integrity re-check
     │
     ▼
 Stage 3  Cross-encoder rerank (bge-reranker-base) → top-5
     PII scrub → <retrieved_clinical_context> XML wrapping → Claude (stream, max_tokens ceiling)
     streaming output filter (canary / schema / metadata leak) → SSE:
       meta · ddi_alert* · citations · token* · suggestion* · disclaimer · done
```

## 5. Threat model (STRIDE summary)

| Threat | Vector | Control (file) |
|---|---|---|
| Spoofing | stolen refresh token | rotation + family revocation on reuse (`core/security.py`) |
| Spoofing | password stuffing | argon2id, lockout 5 tries w/ exponential backoff, constant-time dummy hash (`auth_router.py`) |
| Tampering | audit row edit | hash chain + trigger + REVOKE (`db/sql/rls_and_triggers.sql`) |
| Tampering | KB poisoning | pharmacist approval + HMAC manifest signature + SHA-256 recheck (`rag_service.py`) |
| Repudiation | emergency access | break-glass justification ≥ 30 chars, high-severity audit, auditor review |
| Info disclosure | BOLA / IDOR | ABAC deps + RLS (`api/dependencies.py`, SQL policies) |
| Info disclosure | PHI to LLM | regex + Verhoeff PII scrubber (`services/llm_guardrails.py`) |
| Info disclosure | prompt/schema leak | canary token + output filter (`llm_guardrails.py`) |
| DoS / wallet | LLM abuse | sliding window + daily token budget + hard max_tokens |
| Elevation | LLM excessive agency | no tools given to model, READ ONLY txn, suggestion cards only |
| Elevation | admin reads PHI | no RLS policy for super_admin, masked aggregates only |

## 6. Known deviations from the brief (deliberate)

* `users.totp_backup_codes` (JSONB of argon2 hashes) added — the 12-table spec had nowhere to store the 8 hashed recovery codes.
* `patient_encryption_keys.encrypted_dek` is nullable so shredding can destroy it.
* `audit_logs.severity` column added so break-glass can be flagged `high` and filtered by auditors.
* All routes are under `/api/v1` (break-glass is `POST /api/v1/emergency/break-glass`).
