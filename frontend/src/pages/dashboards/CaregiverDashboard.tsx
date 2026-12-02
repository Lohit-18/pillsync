import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import type { Consent } from "../../lib/types";
import { Alert, Card, cx } from "../../components/ui";
import { AdherenceSummary, DoseRoster, MedicationTable, errorMessage } from "./shared";
import RedeemInvite from "./RedeemInvite";

export default function CaregiverDashboard() {
  const patients = useQuery({ queryKey: ["consented-patients"], queryFn: () => http.get<Consent[]>("/consent/patients") });
  const [selected, setSelected] = useState<string | null>(null);
  const current = patients.data?.find((p) => p.patient_id === selected) ?? patients.data?.[0];
  return (
    <div className="grid gap-6 lg:grid-cols-[280px_1fr]">
      <div className="space-y-6">
        <Card title="My patients">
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
            {patients.data?.length === 0 && <li className="text-sm text-slate-600">No patients yet.</li>}
          </ul>
        </Card>
        <RedeemInvite />
      </div>
      {current ? (
        <div className="space-y-6">
          {current.purpose_scope.includes("view_meds") && (
            <DoseRoster patientId={current.patient_id} canLog={current.purpose_scope.includes("log_adherence")} />
          )}
          {current.purpose_scope.includes("view_adherence") && <AdherenceSummary patientId={current.patient_id} />}
          {current.purpose_scope.includes("view_meds") && <MedicationTable patientId={current.patient_id} />}
        </div>
      ) : (
        <Card><p className="text-sm text-slate-600">Ask the patient for an invite code to start monitoring.</p></Card>
      )}
    </div>
  );
}
