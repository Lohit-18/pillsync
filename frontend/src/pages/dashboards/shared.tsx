import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, http } from "../../lib/apiClient";
import type { Medication } from "../../lib/types";
import { Alert, Badge, Button, Card, statusTone } from "../../components/ui";

export interface ScheduleRow {
  schedule_id: string;
  medication_id: string;
  drug_name: string;
  dosage_strength: string;
  with_food: boolean;
  special_instructions: string | null;
  next_dose_at: string;
  verification_status: string;
}

export interface AdherenceRow {
  id: string;
  schedule_id: string;
  scheduled_for: string;
  status: "taken" | "missed" | "skipped" | "snoozed";
}

export function errorMessage(e: unknown): string {
  return e instanceof ApiError ? e.message : "Request failed";
}

export function MedicationTable({ patientId }: { patientId: string }) {
  const meds = useQuery({ queryKey: ["meds", patientId], queryFn: () => http.get<Medication[]>(`/patients/${patientId}/medications`) });
  return (
    <Card title="Medications">
      {meds.isError && <Alert tone="danger">{errorMessage(meds.error)}</Alert>}
      <table className="w-full text-left text-sm">
        <thead className="text-slate-600"><tr><th className="py-2">Drug</th><th>Strength</th><th>Form</th><th>Status</th></tr></thead>
        <tbody>
          {meds.data?.map((m) => (
            <tr key={m.id} className="border-t border-slate-100">
              <td className="py-2">{m.drug_name} <span className="text-slate-500">({m.generic_name})</span></td>
              <td>{m.dosage_strength}</td>
              <td className="capitalize">{m.form}</td>
              <td><Badge tone={statusTone(m.verification_status)}>{m.verification_status.replace("_", " ")}</Badge></td>
            </tr>
          ))}
          {meds.data?.length === 0 && <tr><td colSpan={4} className="py-2 text-slate-600">No medications.</td></tr>}
        </tbody>
      </table>
    </Card>
  );
}

export function DoseRoster({ patientId, canLog }: { patientId: string; canLog: boolean }) {
  const qc = useQueryClient();
  const schedules = useQuery({ queryKey: ["schedules", patientId], queryFn: () => http.get<ScheduleRow[]>(`/patients/${patientId}/schedules`) });
  const log = useMutation({
    mutationFn: (v: { schedule_id: string; scheduled_for: string; status: "taken" | "skipped" | "snoozed" }) => http.post("/adherence", v),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["adherence", patientId] }),
  });
  return (
    <Card title="Upcoming doses">
      {schedules.isError && <Alert tone="danger">{errorMessage(schedules.error)}</Alert>}
      {log.isError && <Alert tone="danger">{errorMessage(log.error)}</Alert>}
      <ul className="divide-y divide-slate-100">
        {schedules.data?.map((s) => (
          <li key={s.schedule_id} className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div>
              <p className="font-medium">{s.drug_name} {s.dosage_strength}</p>
              <p className="text-xs text-slate-600">
                Next: {new Date(s.next_dose_at).toLocaleString()} {s.with_food && "· with food"} {s.special_instructions && `· ${s.special_instructions}`}
              </p>
            </div>
            {canLog && (
              <div className="flex gap-2">
                <Button onClick={() => log.mutate({ schedule_id: s.schedule_id, scheduled_for: s.next_dose_at, status: "taken" })}>Taken</Button>
                <Button variant="secondary" onClick={() => log.mutate({ schedule_id: s.schedule_id, scheduled_for: s.next_dose_at, status: "snoozed" })}>Snooze</Button>
                <Button variant="ghost" onClick={() => log.mutate({ schedule_id: s.schedule_id, scheduled_for: s.next_dose_at, status: "skipped" })}>Skip</Button>
              </div>
            )}
          </li>
        ))}
        {schedules.data?.length === 0 && <li className="py-3 text-sm text-slate-600">No active schedules.</li>}
      </ul>
    </Card>
  );
}

export function AdherenceSummary({ patientId }: { patientId: string }) {
  const logs = useQuery({ queryKey: ["adherence", patientId], queryFn: () => http.get<AdherenceRow[]>(`/patients/${patientId}/adherence?days=14`) });
  const rows = logs.data ?? [];
  const taken = rows.filter((r) => r.status === "taken").length;
  const missed = rows.filter((r) => r.status === "missed").length;
  const rate = rows.length ? Math.round((taken / rows.length) * 100) : null;
  return (
    <Card title="Adherence (14 days)">
      {logs.isError && <Alert tone="danger">{errorMessage(logs.error)}</Alert>}
      <div className="flex items-end gap-6">
        <div><p className="text-3xl font-semibold">{rate === null ? "–" : `${rate}%`}</p><p className="text-xs text-slate-600">doses taken</p></div>
        <div><p className="text-xl font-semibold text-red-700">{missed}</p><p className="text-xs text-slate-600">missed</p></div>
        <div><p className="text-xl font-semibold">{rows.length}</p><p className="text-xs text-slate-600">logged</p></div>
      </div>
    </Card>
  );
}
