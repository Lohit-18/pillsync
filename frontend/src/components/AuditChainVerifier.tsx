import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ApiError, http } from "../lib/apiClient";
import type { AuditChainResult, AuditRow } from "../lib/types";
import { Alert, Badge, Button, Card, Field } from "./ui";

/**
 * Compliance-auditor view of the SHA-256 hash-chained ledger.
 * Server-side verification recomputes every row hash; the client additionally checks the
 * prev_hash → row_hash links of the visible page so a compromised API cannot silently
 * return a re-ordered or gapped page.
 */
function verifyLinks(rows: AuditRow[]): { ok: boolean; brokenAt: number | null } {
  const asc = [...rows].sort((a, b) => a.seq_id - b.seq_id);
  for (let i = 1; i < asc.length; i++) {
    const prev = asc[i - 1];
    const cur = asc[i];
    if (prev && cur && cur.prev_hash !== prev.row_hash) return { ok: false, brokenAt: cur.seq_id };
  }
  return { ok: true, brokenAt: null };
}

const SEVERITY_TONE = { info: "neutral", warning: "warning", high: "danger", critical: "critical" } as const;

export default function AuditChainVerifier() {
  const [fromSeq, setFromSeq] = useState("");
  const [toSeq, setToSeq] = useState("");
  const [anchor, setAnchor] = useState("");

  const verify = useMutation({
    mutationFn: () => {
      const p = new URLSearchParams();
      if (fromSeq) p.set("from_seq", fromSeq);
      if (toSeq) p.set("to_seq", toSeq);
      const qs = p.toString();
      return http.get<AuditChainResult>(`/audit/verify${qs ? `?${qs}` : ""}`);
    },
  });

  const recent = useQuery({ queryKey: ["audit", "recent"], queryFn: () => http.get<AuditRow[]>("/audit/logs?limit=50") });
  const links = recent.data ? verifyLinks(recent.data) : null;
  const result = verify.data;
  const anchorMismatch = Boolean(result && anchor && result.head_hash && anchor.trim() !== result.head_hash);

  return (
    <div className="space-y-6">
      <Card title="Verify ledger integrity">
        <div className="grid gap-4 md:grid-cols-3">
          <Field label="From sequence (optional)" inputMode="numeric" value={fromSeq} onChange={(e) => setFromSeq(e.target.value.replace(/\D/g, ""))} />
          <Field label="To sequence (optional)" inputMode="numeric" value={toSeq} onChange={(e) => setToSeq(e.target.value.replace(/\D/g, ""))} />
          <Field
            label="Externally anchored head hash (optional)"
            value={anchor}
            onChange={(e) => setAnchor(e.target.value)}
            hint="Compare against a hash you exported earlier to detect tail truncation."
          />
        </div>
        <div className="mt-4">
          <Button onClick={() => verify.mutate()} disabled={verify.isPending}>
            {verify.isPending ? "Recomputing SHA-256 chain…" : "Run full verification"}
          </Button>
        </div>
        <div className="mt-4 space-y-3" aria-live="polite">
          {verify.isError && <Alert tone="danger">{verify.error instanceof ApiError ? verify.error.message : "Verification failed"}</Alert>}
          {result && (
            <Alert tone={result.is_valid && !anchorMismatch ? "success" : "critical"} title={result.is_valid ? "Chain intact" : "Tampering detected"}>
              <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
                <dt>Rows checked</dt><dd>{result.rows_checked.toLocaleString()}</dd>
                <dt>Result</dt><dd>{result.reason}</dd>
                {result.first_broken_seq !== null && (<><dt>First broken row</dt><dd className="font-mono">#{result.first_broken_seq}</dd></>)}
                <dt>Head</dt><dd className="break-all font-mono text-xs">#{result.head_seq ?? "–"} · {result.head_hash ?? "–"}</dd>
                <dt>Verified at</dt><dd>{new Date(result.verified_at).toLocaleString()}</dd>
              </dl>
              {anchorMismatch && <p className="mt-2 font-semibold">Head hash does not match your anchor — entries may have been removed from the end of the ledger.</p>}
            </Alert>
          )}
        </div>
      </Card>

      <Card
        title="Most recent entries"
        actions={links && <Badge tone={links.ok ? "success" : "critical"}>{links.ok ? "Page links verified" : `Link broken at #${links.brokenAt}`}</Badge>}
      >
        {recent.isPending && <p className="text-sm text-slate-600">Loading…</p>}
        {recent.isError && <Alert tone="danger">{recent.error instanceof ApiError ? recent.error.message : "Failed to load"}</Alert>}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-slate-600">
              <tr><th className="py-2 pr-3">#</th><th className="pr-3">Time</th><th className="pr-3">Actor</th><th className="pr-3">Action</th><th className="pr-3">Severity</th><th>Row hash</th></tr>
            </thead>
            <tbody>
              {recent.data?.map((r) => (
                <tr key={r.seq_id} className="border-t border-slate-100 align-top">
                  <td className="py-2 pr-3 font-mono">{r.seq_id}</td>
                  <td className="pr-3 whitespace-nowrap">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="pr-3">{r.actor_role}</td>
                  <td className="pr-3 font-medium">{r.action}</td>
                  <td className="pr-3"><Badge tone={SEVERITY_TONE[r.severity]}>{r.severity}</Badge></td>
                  <td className="font-mono text-xs" title={`prev ${r.prev_hash}`}>{r.row_hash.slice(0, 16)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
