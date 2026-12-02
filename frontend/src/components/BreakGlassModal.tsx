import { useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { ApiError, http } from "../lib/apiClient";
import type { EmergencySnapshot } from "../lib/types";
import { Alert, Badge, Button, Field, TextArea, statusTone } from "./ui";

const MIN_JUSTIFICATION = 30;

function useCountdown(until: string | null): string {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!until) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [until]);
  if (!until) return "";
  const ms = Math.max(0, new Date(until).getTime() - now);
  const m = Math.floor(ms / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  return `${m}:${s.toString().padStart(2, "0")}`;
}

export default function BreakGlassModal({ open, onClose, initialPatientId = "" }: { open: boolean; onClose: () => void; initialPatientId?: string }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [patientId, setPatientId] = useState(initialPatientId);
  const [justification, setJustification] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [snapshot, setSnapshot] = useState<EmergencySnapshot | null>(null);
  const remaining = useCountdown(snapshot?.expires_at ?? null);

  useEffect(() => {
    const d = dialogRef.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  const request = useMutation({
    mutationFn: () => http.post<EmergencySnapshot>("/emergency/break-glass", { patient_id: patientId.trim(), clinical_justification: justification.trim() }),
    onSuccess: setSnapshot,
  });

  const close = () => {
    setSnapshot(null);
    setJustification("");
    setAcknowledged(false);
    request.reset();
    onClose();
  };

  const validUuid = /^[0-9a-fA-F-]{36}$/.test(patientId.trim());
  const canSubmit = validUuid && justification.trim().length >= MIN_JUSTIFICATION && acknowledged && !request.isPending;
  const expired = snapshot !== null && remaining === "0:00";

  return (
    <dialog
      ref={dialogRef}
      onCancel={(e) => { e.preventDefault(); close(); }}
      aria-labelledby="bg-title"
      className="w-full max-w-2xl rounded-[12px] border border-red-200 p-0 backdrop:bg-slate-900/50"
    >
      <div className="space-y-4 p-6">
        <header className="flex items-start justify-between gap-4">
          <div>
            <h2 id="bg-title" className="text-lg font-semibold text-red-800">Emergency access (break-glass)</h2>
            <p className="text-sm text-slate-700">Read-only access to blood group, allergies, conditions and active medications for 30 minutes.</p>
          </div>
          <Button variant="ghost" onClick={close} aria-label="Close emergency access dialog">✕</Button>
        </header>

        {!snapshot && (
          <>
            <Alert tone="warning" title="This action is audited and reported">
              The patient, their caregivers and the compliance team are notified immediately. Use only when the patient cannot consent and care is urgent.
            </Alert>
            <Field label="Patient ID" value={patientId} onChange={(e) => setPatientId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" error={patientId && !validUuid ? "Enter the full patient ID" : undefined} />
            <TextArea
              label="Clinical justification"
              rows={4}
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              hint={`${justification.trim().length}/${MIN_JUSTIFICATION} characters minimum. Describe the emergency and why consent cannot be obtained.`}
            />
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-red-700" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
              I confirm this is a genuine clinical emergency and understand my access will be reviewed.
            </label>
            {request.isError && <Alert tone="danger">{request.error instanceof ApiError ? request.error.message : "Request failed"}</Alert>}
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={close}>Cancel</Button>
              <Button variant="danger" disabled={!canSubmit} onClick={() => request.mutate()}>
                {request.isPending ? "Requesting…" : "Request emergency access"}
              </Button>
            </div>
          </>
        )}

        {snapshot && (
          <div className="space-y-4" aria-live="polite">
            <div className="flex items-center justify-between rounded-[12px] bg-red-50 p-3 ring-1 ring-red-200">
              <span className="text-sm font-medium text-red-900">{expired ? "Access expired" : "Emergency access active"}</span>
              <span className="font-mono text-sm text-red-900" aria-label="Time remaining">{remaining}</span>
            </div>
            {expired ? (
              <Alert tone="neutral">The 30-minute window has closed. The data below is no longer refreshed.</Alert>
            ) : null}
            <dl className="grid grid-cols-2 gap-4 text-sm">
              <div><dt className="text-slate-600">Blood group</dt><dd className="text-2xl font-semibold">{snapshot.blood_group ?? "Not recorded"}</dd></div>
              <div>
                <dt className="text-slate-600">Allergies</dt>
                <dd className="mt-1 flex flex-wrap gap-1">
                  {snapshot.allergies.length ? snapshot.allergies.map((a) => <Badge key={a} tone="critical">{a}</Badge>) : <span>None recorded</span>}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-600">Chronic conditions</dt>
                <dd>{snapshot.chronic_conditions.join(", ") || "None recorded"}</dd>
              </div>
            </dl>
            <table className="w-full text-left text-sm">
              <caption className="mb-2 text-left font-medium">Active medications</caption>
              <thead><tr className="text-slate-600"><th className="py-1">Drug</th><th>Strength</th><th>Status</th></tr></thead>
              <tbody>
                {snapshot.active_medications.map((m) => (
                  <tr key={m.id} className="border-t border-slate-100">
                    <td className="py-2">{m.drug_name} <span className="text-slate-500">({m.generic_name})</span></td>
                    <td>{m.dosage_strength}</td>
                    <td><Badge tone={statusTone(m.verification_status)}>{m.verification_status.replace("_", " ")}</Badge></td>
                  </tr>
                ))}
                {snapshot.active_medications.length === 0 && <tr><td colSpan={3} className="py-2 text-slate-600">No active medications.</td></tr>}
              </tbody>
            </table>
            <div className="flex justify-end"><Button variant="secondary" onClick={close}>Close</Button></div>
          </div>
        )}
      </div>
    </dialog>
  );
}
