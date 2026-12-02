import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import type { DDIAlert, Medication } from "../../lib/types";
import { Alert, Badge, Button, Card, TextArea, statusTone } from "../../components/ui";
import { errorMessage } from "./shared";
import RedeemInvite from "./RedeemInvite";

interface PendingDoc {
  document_id: string;
  filename: string;
  uploaded_by_self: boolean;
  chunks: number;
  injection_flagged_chunks: number;
  preview: string;
}

interface ReviewResult {
  verification_status: string;
  ddi_alerts: DDIAlert[];
}

function ReviewRow({ med }: { med: Medication }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [result, setResult] = useState<ReviewResult | null>(null);
  const review = useMutation({
    mutationFn: (v: { decision: "verify" | "flag"; override_interactions: boolean }) =>
      http.post<ReviewResult>(`/medications/${med.id}/pharmacy-review`, { ...v, note: note || null }),
    onSuccess: (r) => {
      setResult(r);
      void qc.invalidateQueries({ queryKey: ["pharmacy-queue"] });
    },
  });
  const blocking = result?.ddi_alerts.some((a) => a.severity !== "moderate") ?? false;
  const status = result?.verification_status ?? med.verification_status;
  return (
    <li className="space-y-2 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-medium">{med.drug_name} ({med.generic_name}) {med.dosage_strength}</p>
          <p className="font-mono text-xs text-slate-500">patient {med.patient_id}</p>
        </div>
        <Badge tone={statusTone(status)}>{status.replace("_", " ")}</Badge>
      </div>
      {result?.ddi_alerts.map((a) => (
        <Alert key={`${a.drug_a}-${a.drug_b}`} tone={a.severity === "moderate" ? "warning" : "critical"} title={`${a.severity}: ${a.drug_a} + ${a.drug_b}`}>
          {a.clinical_guidance}
        </Alert>
      ))}
      {review.isError && <Alert tone="danger">{errorMessage(review.error)}</Alert>}
      {blocking && <TextArea label="Override justification (at least 20 characters)" rows={2} value={note} onChange={(e) => setNote(e.target.value)} />}
      <div className="flex flex-wrap gap-2">
        <Button disabled={review.isPending} onClick={() => review.mutate({ decision: "verify", override_interactions: false })}>Run DDI check &amp; verify</Button>
        {blocking && (
          <Button variant="danger" disabled={note.length < 20 || review.isPending} onClick={() => review.mutate({ decision: "verify", override_interactions: true })}>
            Override &amp; verify
          </Button>
        )}
        <Button variant="secondary" disabled={review.isPending} onClick={() => review.mutate({ decision: "flag", override_interactions: false })}>Flag</Button>
      </div>
    </li>
  );
}

export default function PharmacistDashboard() {
  const qc = useQueryClient();
  const queue = useQuery({ queryKey: ["pharmacy-queue"], queryFn: () => http.get<Medication[]>("/pharmacy/queue") });
  const pending = useQuery({ queryKey: ["kb-pending"], queryFn: () => http.get<PendingDoc[]>("/rag/kb/pending") });
  const moderate = useMutation({
    mutationFn: (v: { id: string; decision: "approved" | "rejected" }) => http.post(`/rag/kb/${v.id}/moderate`, { decision: v.decision }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kb-pending"] }),
  });
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
      <Card title="Prescriptions awaiting verification">
        {queue.isError && <Alert tone="danger">{errorMessage(queue.error)}</Alert>}
        <ul className="divide-y divide-slate-100">
          {queue.data?.map((m) => <ReviewRow key={m.id} med={m} />)}
          {queue.data?.length === 0 && <li className="py-3 text-sm text-slate-600">Queue is empty.</li>}
        </ul>
      </Card>
      <div className="space-y-6">
        <Card title="Knowledge base approvals">
          <p className="mb-3 text-xs text-slate-600">Four-eyes rule: you cannot approve documents you uploaded.</p>
          {moderate.isError && <Alert tone="danger">{errorMessage(moderate.error)}</Alert>}
          <ul className="space-y-3">
            {pending.data?.map((d) => (
              <li key={d.document_id} className="rounded-[12px] border border-slate-200 p-3 text-sm">
                <p className="font-medium">{d.filename}</p>
                <p className="text-xs text-slate-600">
                  {d.chunks} passages {d.injection_flagged_chunks > 0 && <Badge tone="danger">{d.injection_flagged_chunks} flagged</Badge>}
                </p>
                <p className="mt-2 line-clamp-4 whitespace-pre-wrap text-slate-700">{d.preview}</p>
                <div className="mt-2 flex gap-2">
                  <Button disabled={d.uploaded_by_self || moderate.isPending} onClick={() => moderate.mutate({ id: d.document_id, decision: "approved" })}>Approve</Button>
                  <Button variant="secondary" disabled={d.uploaded_by_self || moderate.isPending} onClick={() => moderate.mutate({ id: d.document_id, decision: "rejected" })}>Reject</Button>
                </div>
              </li>
            ))}
            {pending.data?.length === 0 && <li className="text-sm text-slate-600">Nothing pending.</li>}
          </ul>
        </Card>
        <RedeemInvite />
      </div>
    </div>
  );
}
