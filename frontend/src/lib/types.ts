export type Role = "patient" | "caregiver" | "clinician" | "pharmacist" | "super_admin" | "compliance_auditor";
export type Purpose =
  | "view_profile"
  | "view_meds"
  | "log_adherence"
  | "view_adherence"
  | "rag_query"
  | "prescribe"
  | "verify_meds";

export interface Me {
  user_id: string;
  email: string;
  role: Role;
  totp_enabled: boolean;
  amr: string[];
}

export interface LoginResponse {
  status: "authenticated" | "mfa_required" | "mfa_enrollment_required";
  role: Role;
  user_id: string;
  access_expires_at: string | null;
}

export interface TotpEnrollment {
  provisioning_uri: string;
  secret: string;
  backup_codes: string[];
}

export interface Consent {
  id: string;
  patient_id: string;
  grantee_user_id: string | null;
  grantee_role: "caregiver" | "clinician" | "pharmacist";
  purpose_scope: Purpose[];
  status: "pending" | "active" | "revoked" | "expired";
  otp_expires_at: string | null;
  granted_at: string | null;
  revoked_at: string | null;
}

export interface Medication {
  id: string;
  patient_id: string;
  drug_name: string;
  generic_name: string;
  dosage_strength: string;
  form: string;
  verification_status: "pending_pharmacy" | "verified" | "flagged_interaction" | "discontinued";
  created_at: string;
}

export interface DDIAlert {
  drug_a: string;
  drug_b: string;
  severity: "contraindicated" | "major" | "moderate" | "allergy";
  mechanism: string;
  clinical_guidance: string;
  source_reference: string;
}

export interface Citation {
  index: number;
  filename: string;
  page: number;
  is_global_kb: boolean;
  excerpt: string;
  dense_rank: number | null;
  lexical_rank: number | null;
  rrf_score: number;
  rerank_score: number;
}

export interface SuggestionCard {
  type: string;
  title: string;
  rationale: string;
  requires_role: Role[];
  proposed_action: string;
  auto_executable: false;
}

export interface EmergencySnapshot {
  session_id: string;
  patient_id: string;
  expires_at: string;
  blood_group: string | null;
  allergies: string[];
  chronic_conditions: string[];
  active_medications: Medication[];
}

export interface AuditChainResult {
  is_valid: boolean;
  rows_checked: number;
  first_broken_seq: number | null;
  reason: string;
  head_seq: number | null;
  head_hash: string | null;
  verified_at: string;
}

export interface AuditRow {
  seq_id: number;
  actor_id: string | null;
  actor_role: string;
  action: string;
  severity: "info" | "warning" | "high" | "critical";
  resource_type: string;
  resource_id: string | null;
  request_id: string | null;
  payload_summary: Record<string, unknown>;
  prev_hash: string;
  row_hash: string;
  created_at: string;
}
