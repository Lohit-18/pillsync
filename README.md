# PillSync v3.0

Zero-trust medication adherence, care coordination and clinical RAG platform.
Architecture, threat model and the deliberate schema deviations are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Layout

```
pillsync/
├── docker-compose.yml          postgres(pgvector) · redis · migrate+seed · api · worker · frontend
├── .env.example
├── infra/postgres/00_roles.sh  creates pillsync_owner / pillsync_app (NOBYPASSRLS) / pillsync_maint
├── docs/ARCHITECTURE.md
├── backend/
│   ├── app/
│   │   ├── core/        config · database (RLS binder, pooling) · security (JWT/refresh/TOTP) · crypto_service · redis_client
│   │   ├── models/      models.py — the 12 tables, HNSW + GIN indexes
│   │   ├── db/          bootstrap.py · sql/rls_and_triggers.sql (RLS, hash-chain trigger, verify_audit_chain)
│   │   ├── schemas/     api.py — Pydantic v2 strict contracts
│   │   ├── repositories/audit_repository.py
│   │   ├── services/    ddi_service · rag_service · llm_guardrails · ml_providers · notification_service · adherence_worker
│   │   ├── middleware/  request id · security headers · CSRF header guard
│   │   ├── api/         dependencies.py (RBAC/ABAC/BOLA, break-glass guard, audit logger) · v1/*_router.py
│   │   └── main.py
│   ├── alembic/         async env + 0001_initial_schema
│   ├── scripts/         seed.py · gen_secrets.py
│   └── tests/           conftest.py · test_security_suite.py
└── frontend/src/
    ├── lib/apiClient.ts                 cookie auth, silent refresh, request IDs, SSE reader
    ├── routes/RoleDashboardRouter.tsx   strict per-role routing
    ├── components/ConsentAndErasureManager.tsx · BreakGlassModal.tsx · ClinicalRagAssistant.tsx · AuditChainVerifier.tsx
    └── pages/dashboards/                one dashboard per role
```

## Run it

```powershell
cd backend; python -m scripts.gen_secrets ..\secrets   # writes RS256 keys, prints KEK/HMAC lines
```
Copy `.env.example` to `.env`, paste the two printed `*_B64` lines, change every `change-me-*` value, then:
```powershell
docker compose up --build
```
The `migrate` service applies the schema and prints the demo credentials **once**. Staff roles must enrol TOTP at first login. The UI is at http://localhost:5173.

For plain-HTTP local development set `COOKIE_SECURE=false` (browsers drop `Secure` cookies over http).

## Security test suite

Needs live services (it rebuilds the schema in a dedicated test database, so never point it at real data):
```powershell
docker compose up -d postgres redis
```
Create a `pillsync_test` database owned by `pillsync_owner` (with `vector` extension), then set
`TEST_OWNER_DATABASE_URL`, `TEST_APP_DATABASE_URL`, `TEST_MAINT_DATABASE_URL`, `TEST_REDIS_URL` (use Redis DB 15) and run:
```powershell
cd backend; pytest -q
```
Covers: cross-tenant BOLA (API), RLS denial with app checks bypassed, RAG vector isolation + chunk tamper detection, refresh-token replay family revocation, lockout, audit-ledger append-only + tamper detection, crypto-shredding unrecoverability, break-glass scoping/expiry/audit/alerting, plus guardrail unit tests.

## Before production

* **Clinical content is illustrative.** DDI rules, monographs and disclaimers (hi/te/ta translations) must be validated by clinicians and native speakers.
* **External LLM + PHI.** Prompts are PII-scrubbed, but sending clinical context to any third-party API needs a BAA / DPDP data-processing agreement in place.
* **KEK in env is a dev convenience.** Inject `MASTER_KEK_B64` from a KMS/HSM and rotate with `rotate_kek_wrapping`.
* **Anchor the audit head hash** (returned by `/audit/verify`) to external WORM storage periodically — a hash chain alone cannot detect truncation of the newest rows.
* Pin container images by digest; `MIN_PGVECTOR_VERSION` is enforced at migration and at API startup.
