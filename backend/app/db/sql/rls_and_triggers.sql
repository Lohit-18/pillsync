-- ════════════════════════════════════════════════════════════════════════════
-- PillSync v3.0 — Row-Level Security, tamper-evident audit ledger, privileges.
-- Executed by pillsync_owner after the tables exist (idempotent).
-- Context GUCs are bound per transaction by the API:
--   set_config('app.current_user_id', <uuid>, true)
--   set_config('app.current_role',    <role>, true)
-- ════════════════════════════════════════════════════════════════════════════

-- ─── Context helpers ────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION app_current_user_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION app_current_role() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(NULLIF(current_setting('app.current_role', true), ''), 'anonymous')
$$;

-- Central ABAC predicate shared by every policy. SECURITY DEFINER so policies can
-- consult consent_grants / break_glass_sessions without granting the app role
-- policy-bypassing reads and without recursive RLS evaluation.
CREATE OR REPLACE FUNCTION app_can_access_patient(p_patient uuid, p_purpose text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT CASE
    WHEN p_patient IS NULL OR app_current_user_id() IS NULL THEN false
    WHEN app_current_role() = 'patient' THEN p_patient = app_current_user_id()
    WHEN app_current_role() IN ('caregiver', 'clinician', 'pharmacist') THEN
         EXISTS (
           SELECT 1 FROM consent_grants g
            WHERE g.patient_id = p_patient
              AND g.grantee_user_id = app_current_user_id()
              AND g.grantee_role = app_current_role()
              AND g.status = 'active'
              AND g.purpose_scope ? p_purpose
         )
      OR (
           app_current_role() = 'clinician'
           AND p_purpose IN ('view_meds', 'view_profile', 'emergency_read')
           AND EXISTS (
             SELECT 1 FROM break_glass_sessions b
              WHERE b.patient_id = p_patient
                AND b.clinician_id = app_current_user_id()
                AND b.expires_at > now()
           )
         )
    ELSE false
  END
$$;

-- ─── patient_profiles ───────────────────────────────────────────────────────
ALTER TABLE patient_profiles ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS profiles_select ON patient_profiles;
DROP POLICY IF EXISTS profiles_insert ON patient_profiles;
DROP POLICY IF EXISTS profiles_update ON patient_profiles;
DROP POLICY IF EXISTS profiles_delete ON patient_profiles;
CREATE POLICY profiles_select ON patient_profiles FOR SELECT
  USING (
    app_can_access_patient(user_id, 'view_profile')
 OR app_can_access_patient(user_id, 'verify_meds')   -- pharmacists need allergies for DDI checks
 OR app_can_access_patient(user_id, 'prescribe')     -- prescribers need allergies too
  );
CREATE POLICY profiles_insert ON patient_profiles FOR INSERT
  WITH CHECK (app_current_role() = 'patient' AND user_id = app_current_user_id());
CREATE POLICY profiles_update ON patient_profiles FOR UPDATE
  USING (app_current_role() = 'patient' AND user_id = app_current_user_id())
  WITH CHECK (app_current_role() = 'patient' AND user_id = app_current_user_id());
-- No DELETE policy: erasure anonymises the row (crypto-shredding) instead of deleting it.

-- ─── medications ────────────────────────────────────────────────────────────
ALTER TABLE medications ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meds_select ON medications;
DROP POLICY IF EXISTS meds_insert ON medications;
DROP POLICY IF EXISTS meds_update ON medications;
CREATE POLICY meds_select ON medications FOR SELECT
  USING (app_can_access_patient(patient_id, 'view_meds') OR app_can_access_patient(patient_id, 'verify_meds'));
CREATE POLICY meds_insert ON medications FOR INSERT
  WITH CHECK (
    app_current_role() = 'clinician'
    AND prescribed_by_clinician_id = app_current_user_id()
    AND app_can_access_patient(patient_id, 'prescribe')
  );
CREATE POLICY meds_update ON medications FOR UPDATE
  USING (
    (app_current_role() = 'clinician'  AND app_can_access_patient(patient_id, 'prescribe'))
 OR (app_current_role() = 'pharmacist' AND app_can_access_patient(patient_id, 'verify_meds'))
  )
  WITH CHECK (
    (app_current_role() = 'clinician'  AND app_can_access_patient(patient_id, 'prescribe'))
 OR (app_current_role() = 'pharmacist' AND app_can_access_patient(patient_id, 'verify_meds'))
  );

-- ─── dosage_schedules (extra layer beyond the brief) ────────────────────────
ALTER TABLE dosage_schedules ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sched_select ON dosage_schedules;
DROP POLICY IF EXISTS sched_write ON dosage_schedules;
DROP POLICY IF EXISTS sched_update ON dosage_schedules;
CREATE POLICY sched_select ON dosage_schedules FOR SELECT
  USING (app_can_access_patient(patient_id, 'view_meds') OR app_can_access_patient(patient_id, 'log_adherence'));
CREATE POLICY sched_write ON dosage_schedules FOR INSERT
  WITH CHECK (app_current_role() = 'clinician' AND app_can_access_patient(patient_id, 'prescribe'));
CREATE POLICY sched_update ON dosage_schedules FOR UPDATE
  USING (app_current_role() = 'clinician' AND app_can_access_patient(patient_id, 'prescribe'))
  WITH CHECK (app_current_role() = 'clinician' AND app_can_access_patient(patient_id, 'prescribe'));

-- ─── adherence_logs ─────────────────────────────────────────────────────────
ALTER TABLE adherence_logs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS adh_select ON adherence_logs;
DROP POLICY IF EXISTS adh_insert ON adherence_logs;
DROP POLICY IF EXISTS adh_update ON adherence_logs;
CREATE POLICY adh_select ON adherence_logs FOR SELECT
  USING (app_can_access_patient(patient_id, 'view_adherence') OR app_can_access_patient(patient_id, 'log_adherence'));
CREATE POLICY adh_insert ON adherence_logs FOR INSERT
  WITH CHECK (app_can_access_patient(patient_id, 'log_adherence') AND logged_by_user_id = app_current_user_id());
CREATE POLICY adh_update ON adherence_logs FOR UPDATE
  USING (app_can_access_patient(patient_id, 'log_adherence'))
  WITH CHECK (app_can_access_patient(patient_id, 'log_adherence') AND logged_by_user_id = app_current_user_id());

-- ─── medical_document_chunks (vector store tenancy — LLM09) ─────────────────
ALTER TABLE medical_document_chunks ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS chunks_select ON medical_document_chunks;
DROP POLICY IF EXISTS chunks_insert ON medical_document_chunks;
DROP POLICY IF EXISTS chunks_update ON medical_document_chunks;
DROP POLICY IF EXISTS chunks_delete ON medical_document_chunks;
CREATE POLICY chunks_select ON medical_document_chunks FOR SELECT
  USING (
    (is_global_kb AND approval_status = 'approved' AND app_current_role() IN ('patient','caregiver','clinician','pharmacist'))
 OR (is_global_kb AND app_current_role() = 'pharmacist')                       -- moderation queue
 OR (NOT is_global_kb AND app_can_access_patient(patient_id, 'rag_query'))
  );
CREATE POLICY chunks_insert ON medical_document_chunks FOR INSERT
  WITH CHECK (
    (NOT is_global_kb AND app_current_role() IN ('patient','caregiver')
       AND app_can_access_patient(patient_id, 'rag_query')
       AND uploaded_by_user_id = app_current_user_id())
 OR (is_global_kb AND app_current_role() = 'pharmacist'
       AND uploaded_by_user_id = app_current_user_id()
       AND approval_status = 'pending_pharmacist')
  );
CREATE POLICY chunks_update ON medical_document_chunks FOR UPDATE
  USING (is_global_kb AND app_current_role() = 'pharmacist')
  WITH CHECK (is_global_kb AND app_current_role() = 'pharmacist');
CREATE POLICY chunks_delete ON medical_document_chunks FOR DELETE
  USING (NOT is_global_kb AND app_current_role() = 'patient' AND patient_id = app_current_user_id());

-- ─── audit_logs: append-only, hash-chained ──────────────────────────────────
CREATE OR REPLACE FUNCTION audit_row_digest(
  p_seq bigint, p_actor uuid, p_role text, p_action text, p_severity text,
  p_rtype text, p_rid text, p_ip inet, p_ua text, p_req text,
  p_payload jsonb, p_created timestamptz, p_prev text
) RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT encode(sha256(convert_to(concat_ws('|',
    p_seq::text,
    COALESCE(p_actor::text, ''),
    p_role, p_action, p_severity, p_rtype,
    COALESCE(p_rid, ''),
    COALESCE(host(p_ip), ''),
    COALESCE(p_ua, ''),
    COALESCE(p_req, ''),
    p_payload::text,                                  -- jsonb text form is canonical
    to_char(p_created AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    p_prev
  ), 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION audit_logs_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_prev text;
BEGIN
  -- Serialise chain extension; the lock is held until COMMIT so seq order == chain order.
  PERFORM pg_advisory_xact_lock(7461001);
  NEW.seq_id     := nextval(pg_get_serial_sequence('audit_logs', 'seq_id'));
  NEW.created_at := clock_timestamp();
  NEW.payload_summary := COALESCE(NEW.payload_summary, '{}'::jsonb);
  NEW.severity   := COALESCE(NEW.severity, 'info');
  SELECT a.row_hash INTO v_prev FROM audit_logs a ORDER BY a.seq_id DESC LIMIT 1;
  NEW.prev_hash  := COALESCE(v_prev, repeat('0', 64));
  NEW.row_hash   := audit_row_digest(NEW.seq_id, NEW.actor_id, NEW.actor_role, NEW.action, NEW.severity,
                                     NEW.resource_type, NEW.resource_id, NEW.ip_address, NEW.user_agent,
                                     NEW.request_id, NEW.payload_summary, NEW.created_at, NEW.prev_hash);
  RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION audit_logs_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only: % is forbidden', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END
$$;

DROP TRIGGER IF EXISTS trg_audit_chain ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_no_mutation ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_chain       BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_chain();
CREATE TRIGGER trg_audit_no_mutation BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
CREATE TRIGGER trg_audit_no_truncate BEFORE TRUNCATE ON audit_logs FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_immutable();

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_select ON audit_logs;
DROP POLICY IF EXISTS audit_insert ON audit_logs;
CREATE POLICY audit_select ON audit_logs FOR SELECT USING (app_current_role() = 'compliance_auditor');
CREATE POLICY audit_insert ON audit_logs FOR INSERT WITH CHECK (true);

-- The only write path for runtime roles. SECURITY DEFINER so INSERT ... RETURNING does not
-- need the auditor-only SELECT policy, and so runtime roles need no direct INSERT grant.
CREATE OR REPLACE FUNCTION append_audit(
  p_actor uuid, p_role text, p_action text, p_severity text, p_rtype text, p_rid text,
  p_ip inet, p_ua text, p_req text, p_payload jsonb
) RETURNS TABLE (out_seq bigint, out_hash text)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO audit_logs (actor_id, actor_role, action, severity, resource_type, resource_id,
                          ip_address, user_agent, request_id, payload_summary, prev_hash, row_hash)
  VALUES (p_actor, p_role, p_action, COALESCE(p_severity, 'info'), p_rtype, p_rid,
          p_ip, p_ua, p_req, COALESCE(p_payload, '{}'::jsonb), '', '')
  RETURNING audit_logs.seq_id, audit_logs.row_hash
$$;

CREATE OR REPLACE FUNCTION verify_audit_chain(p_from bigint DEFAULT NULL, p_to bigint DEFAULT NULL)
RETURNS TABLE (is_valid boolean, rows_checked bigint, first_broken_seq bigint, reason text, head_seq bigint, head_hash text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  r record;
  v_expected_prev text;
  v_calc text;
  v_count bigint := 0;
  v_last_seq bigint;
  v_last_hash text;
BEGIN
  IF app_current_role() <> 'compliance_auditor' AND session_user <> 'pillsync_owner' THEN
    RAISE EXCEPTION 'verify_audit_chain requires compliance_auditor' USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF p_from IS NULL THEN
    v_expected_prev := repeat('0', 64);
  ELSE
    SELECT a.row_hash INTO v_expected_prev FROM audit_logs a WHERE a.seq_id < p_from ORDER BY a.seq_id DESC LIMIT 1;
    v_expected_prev := COALESCE(v_expected_prev, repeat('0', 64));
  END IF;

  FOR r IN
    SELECT * FROM audit_logs a
     WHERE (p_from IS NULL OR a.seq_id >= p_from) AND (p_to IS NULL OR a.seq_id <= p_to)
     ORDER BY a.seq_id
  LOOP
    v_count := v_count + 1;
    IF r.prev_hash <> v_expected_prev THEN
      RETURN QUERY SELECT false, v_count, r.seq_id, 'prev_hash link broken (row inserted/deleted/reordered)'::text, v_last_seq, v_last_hash;
      RETURN;
    END IF;
    v_calc := audit_row_digest(r.seq_id, r.actor_id, r.actor_role, r.action, r.severity, r.resource_type,
                               r.resource_id, r.ip_address, r.user_agent, r.request_id, r.payload_summary,
                               r.created_at, r.prev_hash);
    IF v_calc <> r.row_hash THEN
      RETURN QUERY SELECT false, v_count, r.seq_id, 'row_hash mismatch (row content altered)'::text, v_last_seq, v_last_hash;
      RETURN;
    END IF;
    v_expected_prev := r.row_hash;
    v_last_seq := r.seq_id;
    v_last_hash := r.row_hash;
  END LOOP;

  RETURN QUERY SELECT true, v_count, NULL::bigint, 'chain intact'::text, v_last_seq, v_last_hash;
END
$$;

-- PHI-blinded aggregate telemetry for super_admin (no row-level PHI ever leaves).
CREATE OR REPLACE FUNCTION admin_platform_metrics() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF app_current_role() <> 'super_admin' THEN
    RAISE EXCEPTION 'super_admin only' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN jsonb_build_object(
    'users_by_role', (SELECT COALESCE(jsonb_object_agg(name, n), '{}'::jsonb) FROM (
        SELECT r.name, count(u.id) AS n FROM roles r LEFT JOIN users u ON u.role_id = r.id AND u.is_active GROUP BY r.name) s),
    'active_consents', (SELECT count(*) FROM consent_grants WHERE status = 'active'),
    'medications_by_status', (SELECT COALESCE(jsonb_object_agg(verification_status, n), '{}'::jsonb) FROM (
        SELECT verification_status, count(*) AS n FROM medications GROUP BY 1) s),
    'adherence_rate_7d', (SELECT CASE WHEN count(*) = 0 THEN NULL
        ELSE round(100.0 * count(*) FILTER (WHERE status = 'taken') / count(*), 1) END
        FROM adherence_logs WHERE scheduled_for > now() - interval '7 days'),
    'kb_chunks', jsonb_build_object(
        'global_approved', (SELECT count(*) FROM medical_document_chunks WHERE is_global_kb AND approval_status = 'approved'),
        'global_pending',  (SELECT count(*) FROM medical_document_chunks WHERE is_global_kb AND approval_status = 'pending_pharmacist'),
        'personal',        (SELECT count(*) FROM medical_document_chunks WHERE NOT is_global_kb)),
    'break_glass_24h', (SELECT count(*) FROM break_glass_sessions WHERE granted_at > now() - interval '24 hours'),
    'shredded_patients', (SELECT count(*) FROM patient_encryption_keys WHERE is_shredded)
  );
END
$$;

-- ─── Privileges ─────────────────────────────────────────────────────────────
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pillsync_app, pillsync_maint;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO pillsync_app, pillsync_maint;
-- Reference data is read-only at runtime.
REVOKE INSERT, UPDATE, DELETE ON roles, ddi_interaction_rules FROM pillsync_app, pillsync_maint;
-- The ledger is append-only for every runtime role (trigger enforces it for the owner too).
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_logs FROM pillsync_app, pillsync_maint;
REVOKE ALL ON FUNCTION append_audit(uuid, text, text, text, text, text, inet, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION append_audit(uuid, text, text, text, text, text, inet, text, text, jsonb)
  TO pillsync_app, pillsync_maint;
-- Keys table: never deletable at runtime (shredding NULLs the DEK instead).
REVOKE DELETE ON patient_encryption_keys FROM pillsync_app, pillsync_maint;
REVOKE ALL ON FUNCTION verify_audit_chain(bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION admin_platform_metrics() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION verify_audit_chain(bigint, bigint) TO pillsync_app;
GRANT EXECUTE ON FUNCTION admin_platform_metrics() TO pillsync_app;
