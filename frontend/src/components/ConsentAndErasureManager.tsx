import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, http } from "../lib/apiClient";
import type { Consent, Purpose } from "../lib/types";
import { useAuth } from "../auth/AuthContext";
import { Alert, Badge, Button, Card, Field, statusTone } from "./ui";

type GranteeRole = Consent["grantee_role"];

const PURPOSE_LABELS: Record<Purpose, string> = {
  view_profile: "View my profile",
  view_meds: "View my medications",
  log_adherence: "Log doses on my behalf",
  view_adherence: "See my adherence history",
  rag_query: "Ask the assistant about my records",
  prescribe: "Prescribe and edit medications",
  verify_meds: "Verify prescriptions for dispensing",
};

const ALLOWED: Record<GranteeRole, Purpose[]> = {
  caregiver: ["view_profile", "view_meds", "log_adherence", "view_adherence", "rag_query"],
  clinician: ["view_profile", "view_meds", "view_adherence", "rag_query", "prescribe"],
  pharmacist: ["view_meds", "verify_meds"],
};

interface InviteResponse {
  grant_id: string;
  otp: string;
  expires_at: string;
}

interface ErasureCertificate {
  certificate_id: string;
  erased_at: string;
  chunks_purged: number;
  consents_revoked: number;
  digest: string;
  audit_seq_id: number;
  audit_row_hash: string;
}

export default function ConsentAndErasureManager() {
  const qc = useQueryClient();
  const { refetch } = useAuth();
  const [role, setRole] = useState<GranteeRole>("caregiver");
  const [purposes, setPurposes] = useState<Purpose[]>(["view_meds", "view_adherence"]);
  const [invite, setInvite] = useState<InviteResponse | null>(null);
  const [erasePassword, setErasePassword] = useState("");
  const [erasePhrase, setErasePhrase] = useState("");
  const [certificate, setCertificate] = useState<ErasureCertificate | null>(null);

  const consents = useQuery({ queryKey: ["consents"], queryFn: () => http.get<Consent[]>("/consent") });

  const createInvite = useMutation({
    mutationFn: () => http.post<InviteResponse>("/consent/invites", { grantee_role: role, purpose_scope: purposes }),
    onSuccess: (data) => {
      setInvite(data);
      void qc.invalidateQueries({ queryKey: ["consents"] });
    },
  });

  const revoke = useMutation({
    mutationFn: (id: string) => http.post<Consent>(`/consent/${id}/revoke`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["consents"] }),
  });

  const erase = useMutation({
    mutationFn: () => http.post<ErasureCertificate>("/patients/me/erasure", { password: erasePassword, confirmation_phrase: erasePhrase }),
    onSuccess: (cert) => {
      // Keep the cache until the user leaves so the certificate stays on screen.
      setCertificate(cert);
      setErasePassword("");
    },
  });

  const exportData = async () => {
    const data = await http.get<unknown>("/patients/me/export");
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `pillsync-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const changeRole = (r: GranteeRole) => {
    setRole(r);
    setPurposes((p) => p.filter((x) => ALLOWED[r].includes(x)));
  };

  const togglePurpose = (p: Purpose) => setPurposes((cur) => (cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p]));

  if (certificate) {
    return (
      <Card title="Your data has been erased">
        <div className="space-y-3 text-sm">
          <Alert tone="success" title="Erasure certificate issued">
            Your encryption key was destroyed, so your stored health information can no longer be decrypted by anyone, including PillSync.
          </Alert>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
            <dt className="text-slate-600">Certificate</dt><dd className="font-mono">{certificate.certificate_id}</dd>
            <dt className="text-slate-600">Erased at</dt><dd>{new Date(certificate.erased_at).toLocaleString()}</dd>
            <dt className="text-slate-600">Documents purged</dt><dd>{certificate.chunks_purged} chunks</dd>
            <dt className="text-slate-600">Consents revoked</dt><dd>{certificate.consents_revoked}</dd>
            <dt className="text-slate-600">Ledger entry</dt><dd className="break-all font-mono text-xs">#{certificate.audit_seq_id} · {certificate.audit_row_hash}</dd>
          </dl>
          <Button onClick={() => { qc.clear(); void refetch(); }}>Finish</Button>
        </div>
      </Card>
    );
  }

  const errorText = (e: unknown) => (e instanceof ApiError ? e.message : "Request failed");

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card title="Share access with a code">
        <div className="space-y-4">
          <fieldset>
            <legend className="mb-2 text-sm font-medium text-slate-800">Who are you sharing with?</legend>
            <div className="flex gap-2">
              {(Object.keys(ALLOWED) as GranteeRole[]).map((r) => (
                <label key={r} className={`cursor-pointer rounded-[12px] border px-3 py-2 text-sm capitalize ${role === r ? "border-teal-700 bg-teal-50" : "border-slate-300"}`}>
                  <input type="radio" name="grantee-role" className="sr-only" checked={role === r} onChange={() => changeRole(r)} />
                  {r}
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset>
            <legend className="mb-2 text-sm font-medium text-slate-800">What can they do?</legend>
            <div className="space-y-2">
              {ALLOWED[role].map((p) => (
                <label key={p} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="h-4 w-4 accent-teal-700" checked={purposes.includes(p)} onChange={() => togglePurpose(p)} />
                  {PURPOSE_LABELS[p]}
                </label>
              ))}
            </div>
          </fieldset>
          {createInvite.isError && <Alert tone="danger">{errorText(createInvite.error)}</Alert>}
          <Button disabled={purposes.length === 0 || createInvite.isPending} onClick={() => createInvite.mutate()}>
            Generate one-time code
          </Button>
          {invite && (
            <Alert tone="info" title="Share both values with the person, in person or by phone">
              <p className="mt-2">Invite ID: <span className="break-all font-mono">{invite.grant_id}</span></p>
              <p className="mt-1 text-2xl font-semibold tracking-[0.3em]" aria-label={`Code ${invite.otp.split("").join(" ")}`}>{invite.otp}</p>
              <p className="mt-1 text-xs">Expires {new Date(invite.expires_at).toLocaleTimeString()}. It works once.</p>
            </Alert>
          )}
        </div>
      </Card>

      <Card title="Who has access">
        {consents.isPending && <p className="text-sm text-slate-600">Loading…</p>}
        {consents.isError && <Alert tone="danger">{errorText(consents.error)}</Alert>}
        <ul className="divide-y divide-slate-100">
          {consents.data?.map((c) => (
            <li key={c.id} className="flex items-start justify-between gap-3 py-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium capitalize">{c.grantee_role}</span>
                  <Badge tone={statusTone(c.status)}>{c.status}</Badge>
                </div>
                <p className="text-xs text-slate-600">{c.purpose_scope.map((p) => PURPOSE_LABELS[p]).join(" · ")}</p>
              </div>
              {(c.status === "active" || c.status === "pending") && (
                <Button variant="secondary" disabled={revoke.isPending} onClick={() => revoke.mutate(c.id)}>Revoke</Button>
              )}
            </li>
          ))}
          {consents.data?.length === 0 && <li className="py-3 text-sm text-slate-600">You have not shared access with anyone.</li>}
        </ul>
      </Card>

      <Card title="Download my data">
        <p className="mb-3 text-sm text-slate-700">Get a copy of everything PillSync holds about you (DPDP right to access).</p>
        <Button variant="secondary" onClick={() => void exportData()}>Download JSON export</Button>
      </Card>

      <Card title="Erase my data" className="border-red-200">
        <div className="space-y-3">
          <Alert tone="danger" title="This cannot be undone">
            Your encryption key will be destroyed, uploaded documents deleted, all sharing revoked and your account closed.
            A tamper-evident erasure record is kept for legal compliance; it contains no health information.
          </Alert>
          <Field label="Current password" type="password" autoComplete="current-password" value={erasePassword} onChange={(e) => setErasePassword(e.target.value)} />
          <Field label='Type "ERASE MY DATA" to confirm' value={erasePhrase} onChange={(e) => setErasePhrase(e.target.value)} />
          {erase.isError && <Alert tone="danger">{errorText(erase.error)}</Alert>}
          <Button variant="danger" disabled={erasePhrase !== "ERASE MY DATA" || !erasePassword || erase.isPending} onClick={() => erase.mutate()}>
            Permanently erase my data
          </Button>
        </div>
      </Card>
    </div>
  );
}
