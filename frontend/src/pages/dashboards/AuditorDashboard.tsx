import { useState } from "react";
import { Link } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import type { AuditRow } from "../../lib/types";
import { Alert, Badge, Button, Card, TextArea } from "../../components/ui";
import { errorMessage } from "./shared";

interface BreakGlassRow {
  id: string;
  clinician_id: string;
  patient_id: string;
  justification: string;
  granted_at: string;
  expires_at: string;
}

function ReviewItem({ row }: { row: BreakGlassRow }) {
  const qc = useQueryClient();
  const [notes, setNotes] = useState("");
  const review = useMutation({
    mutationFn: () => http.post(`/audit/break-glass/${row.id}/review`, { review_notes: notes }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["break-glass"] }),
  });
  return (
    <li className="space-y-2 py-4 text-sm">
      <p>
        <span className="text-slate-600">Clinician</span> <span className="font-mono text-xs">{row.clinician_id}</span>{" "}
        → <span className="text-slate-600">patient</span> <span className="font-mono text-xs">{row.patient_id}</span>
      </p>
      <p className="text-xs text-slate-600">
        {new Date(row.granted_at).toLocaleString()} – {new Date(row.expires_at).toLocaleTimeString()}
      </p>
      <blockquote className="rounded-[12px] bg-slate-50 p-3">{row.justification}</blockquote>
      <TextArea label="Review notes" rows={2} value={notes} onChange={(e) => setNotes(e.target.value)} />
      {review.isError && <Alert tone="danger">{errorMessage(review.error)}</Alert>}
      <Button disabled={notes.length < 10 || review.isPending} onClick={() => review.mutate()}>Record review</Button>
    </li>
  );
}

export default function AuditorDashboard() {
  const bg = useQuery({ queryKey: ["break-glass"], queryFn: () => http.get<BreakGlassRow[]>("/audit/break-glass?unreviewed_only=true") });
  const high = useQuery({ queryKey: ["audit", "high"], queryFn: () => http.get<AuditRow[]>("/audit/logs?severity=high&limit=50") });
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card title="Break-glass sessions awaiting review" actions={<Badge tone={bg.data?.length ? "danger" : "success"}>{bg.data?.length ?? 0}</Badge>}>
        {bg.isError && <Alert tone="danger">{errorMessage(bg.error)}</Alert>}
        <ul className="divide-y divide-slate-100">
          {bg.data?.map((r) => <ReviewItem key={r.id} row={r} />)}
          {bg.data?.length === 0 && <li className="py-3 text-sm text-slate-600">All sessions reviewed.</li>}
        </ul>
      </Card>
      <Card title="High-severity events" actions={<Link className="text-sm font-medium text-teal-800 underline" to="/audit/verify">Verify chain</Link>}>
        {high.isError && <Alert tone="danger">{errorMessage(high.error)}</Alert>}
        <ul className="divide-y divide-slate-100 text-sm">
          {high.data?.map((r) => (
            <li key={r.seq_id} className="py-2">
              <p className="font-medium">#{r.seq_id} {r.action}</p>
              <p className="text-xs text-slate-600">{new Date(r.created_at).toLocaleString()} · {r.actor_role} · {r.resource_type}</p>
            </li>
          ))}
          {high.data?.length === 0 && <li className="py-2 text-slate-600">No high-severity events.</li>}
        </ul>
      </Card>
    </div>
  );
}
