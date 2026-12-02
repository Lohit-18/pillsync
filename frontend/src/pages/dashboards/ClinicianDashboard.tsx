import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import type { Consent, DDIAlert } from "../../lib/types";
import BreakGlassModal from "../../components/BreakGlassModal";
import { Alert, Badge, Button, Card, Field, cx } from "../../components/ui";
import { AdherenceSummary, MedicationTable, errorMessage } from "./shared";
import RedeemInvite from "./RedeemInvite";

const EMPTY_RX = { drug_name: "", generic_name: "", dosage_strength: "", form: "tablet", cron: "0 9 * * *", with_food: false };

function PrescribeForm({ patientId }: { patientId: string }) {
  const qc = useQueryClient();
  const [rx, setRx] = useState(EMPTY_RX);
  const [alerts, setAlerts] = useState<DDIAlert[]>([]);
  const submit = useMutation({
    mutationFn: () =>
      http.post<{ ddi_alerts: DDIAlert[] }>(`/patients/${patientId}/medications`, {
        drug_name: rx.drug_name,
        generic_name: rx.generic_name,
        dosage_strength: rx.dosage_strength,
        form: rx.form,
        schedule: {
          cron_expression: rx.cron,
          timezone: "Asia/Kolkata",
          with_food: rx.with_food,
          start_date: new Date().toISOString().slice(0, 10),
        },
      }),
    onSuccess: (res) => {
      setAlerts(res.ddi_alerts);
      setRx(EMPTY_RX);
      void qc.invalidateQueries({ queryKey: ["meds", patientId] });
    },
  });
  return (
    <Card title="New prescription (signed with your authenticated session)">
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Brand / drug name" value={rx.drug_name} onChange={(e) => setRx({ ...rx, drug_name: e.target.value })} />
        <Field label="Generic name" value={rx.generic_name} onChange={(e) => setRx({ ...rx, generic_name: e.target.value })} />
        <Field label="Strength" placeholder="500 mg" value={rx.dosage_strength} onChange={(e) => setRx({ ...rx, dosage_strength: e.target.value })} />
        <div className="space-y-1">
          <label htmlFor="rx-form" className="block text-sm font-medium">Form</label>
          <select id="rx-form" value={rx.form} onChange={(e) => setRx({ ...rx, form: e.target.value })} className="w-full rounded-[12px] border border-slate-300 px-3 py-2 text-sm">
            <option value="tablet">Tablet</option>
            <option value="capsule">Capsule</option>
            <option value="injection">Injection</option>
          </select>
        </div>
        <Field label="Schedule (cron, IST)" hint="e.g. 0 9,21 * * * = 9am and 9pm daily" value={rx.cron} onChange={(e) => setRx({ ...rx, cron: e.target.value })} />
        <label className="flex items-center gap-2 self-end text-sm">
          <input type="checkbox" className="h-4 w-4 accent-teal-700" checked={rx.with_food} onChange={(e) => setRx({ ...rx, with_food: e.target.checked })} />
          Take with food
        </label>
      </div>
      <div className="mt-4 space-y-2">
        {submit.isError && <Alert tone="danger">{errorMessage(submit.error)}</Alert>}
        {submit.isSuccess && <Alert tone="success">Prescription signed and sent to pharmacy verification.</Alert>}
        {alerts.map((a) => (
          <Alert key={`${a.drug_a}-${a.drug_b}`} tone={a.severity === "moderate" ? "warning" : "critical"} title={`${a.severity.toUpperCase()}: ${a.drug_a} + ${a.drug_b}`}>
            {a.clinical_guidance}
          </Alert>
        ))}
        <Button disabled={!rx.drug_name || !rx.generic_name || !rx.dosage_strength || submit.isPending} onClick={() => submit.mutate()}>
          Sign &amp; submit
        </Button>
      </div>
    </Card>
  );
}

export default function ClinicianDashboard() {
  const patients = useQuery({ queryKey: ["consented-patients"], queryFn: () => http.get<Consent[]>("/consent/patients") });
  const [selected, setSelected] = useState<string | null>(null);
  const [breakGlassOpen, setBreakGlassOpen] = useState(false);
  const current = patients.data?.find((p) => p.patient_id === selected) ?? patients.data?.[0];
  return (
    <div className="grid gap-6 lg:grid-cols-[280px_1fr]">
      <div className="space-y-6">
        <Card title="Consented patients">
          {patients.isError && <Alert tone="danger">{errorMessage(patients.error)}</Alert>}
          <ul className="space-y-1">
            {patients.data?.map((p) => (
              <li key={p.id}>
                <button
                  type="button"
                  onClick={() => setSelected(p.patient_id)}
                  className={cx("w-full rounded-[12px] px-3 py-2 text-left font-mono text-xs", current?.patient_id === p.patient_id ? "bg-teal-50 text-teal-900" : "hover:bg-slate-100")}
                >
                  {p.patient_id}
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Emergency">
          <p className="mb-3 text-sm text-slate-600">For an unconscious or non-consenting patient in an emergency.</p>
          <Button variant="danger" className="w-full" onClick={() => setBreakGlassOpen(true)}>Break-glass access</Button>
        </Card>
        <RedeemInvite />
      </div>
      <div className="space-y-6">
        {current ? (
          <>
            <div className="flex flex-wrap gap-1">
              {current.purpose_scope.map((p) => <Badge key={p} tone="info">{p.replace("_", " ")}</Badge>)}
            </div>
            {current.purpose_scope.includes("view_meds") && <MedicationTable patientId={current.patient_id} />}
            {current.purpose_scope.includes("view_adherence") && <AdherenceSummary patientId={current.patient_id} />}
            {current.purpose_scope.includes("prescribe") && <PrescribeForm patientId={current.patient_id} />}
          </>
        ) : (
          <Card><p className="text-sm text-slate-600">No consented patients yet.</p></Card>
        )}
      </div>
      <BreakGlassModal open={breakGlassOpen} onClose={() => setBreakGlassOpen(false)} />
    </div>
  );
}
