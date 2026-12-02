import { useRef, useState, type FormEvent } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import ReactMarkdown from "react-markdown";
import rehypeSanitize, { defaultSchema } from "rehype-sanitize";
import { ApiError, http, rawFetch, readSSE } from "../lib/apiClient";
import type { Citation, Consent, DDIAlert, SuggestionCard } from "../lib/types";
import { useAuth } from "../auth/AuthContext";
import { Alert, Badge, Button, Card, cx } from "./ui";

interface AssistantTurn {
  id: string;
  question: string;
  answer: string;
  alerts: DDIAlert[];
  citations: Citation[];
  suggestions: SuggestionCard[];
  disclaimer: string | null;
  error: string | null;
  done: boolean;
}

const MAX_UPLOAD = 10 * 1024 * 1024;

// LLM output is untrusted: strict allow-list, no raw HTML, no images, safe link protocols only.
const sanitizeSchema = {
  ...defaultSchema,
  tagNames: ["p", "strong", "em", "ul", "ol", "li", "code", "pre", "blockquote", "h3", "h4", "a", "br", "table", "thead", "tbody", "tr", "th", "td"],
  protocols: { href: ["https"] },
  attributes: { a: ["href"] },
};

const SEVERITY_STYLE: Record<DDIAlert["severity"], { tone: "critical" | "danger" | "warning"; label: string }> = {
  contraindicated: { tone: "critical", label: "Contraindicated" },
  allergy: { tone: "critical", label: "Allergy conflict" },
  major: { tone: "danger", label: "Major interaction" },
  moderate: { tone: "warning", label: "Moderate interaction" },
};

function DDIBanner({ alert }: { alert: DDIAlert }) {
  const s = SEVERITY_STYLE[alert.severity];
  const isAllergy = alert.severity === "allergy";
  return (
    <div role="alert" className={cx("rounded-[12px] border-l-4 p-3 text-sm", s.tone === "critical" ? "border-red-700 bg-red-50" : s.tone === "danger" ? "border-red-500 bg-red-50" : "border-amber-500 bg-amber-50")}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={s.tone}>{s.label}</Badge>
        <span className="font-semibold">{alert.drug_a} + {isAllergy ? alert.drug_b.replace("allergy:", "allergy to ") : alert.drug_b}</span>
        <span className="text-xs text-slate-600">Deterministic safety rule — independent of the AI answer</span>
      </div>
      <p className="mt-1">{alert.clinical_guidance}</p>
      <p className="mt-1 text-xs text-slate-600">{alert.mechanism} · {alert.source_reference}</p>
    </div>
  );
}

function CitationCard({ c }: { c: Citation }) {
  return (
    <details className="rounded-[12px] border border-slate-200 bg-white p-3 text-sm">
      <summary className="cursor-pointer list-none">
        <span className="font-medium">[{c.index}] {c.filename}, p.{c.page}</span>{" "}
        <Badge tone={c.is_global_kb ? "info" : "neutral"}>{c.is_global_kb ? "Verified knowledge base" : "Your document"}</Badge>
      </summary>
      <p className="mt-2 whitespace-pre-wrap text-slate-700">{c.excerpt}</p>
      <p className="mt-2 text-xs text-slate-500">
        semantic rank {c.dense_rank ?? "–"} · keyword rank {c.lexical_rank ?? "–"} · RRF {c.rrf_score.toFixed(4)} · rerank {c.rerank_score.toFixed(3)}
      </p>
    </details>
  );
}

export default function ClinicalRagAssistant() {
  const { me } = useAuth();
  const role = me?.role;
  const [question, setQuestion] = useState("");
  const [turns, setTurns] = useState<AssistantTurn[]>([]);
  const [patientId, setPatientId] = useState<string>("");
  const [streaming, setStreaming] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const patients = useQuery({
    queryKey: ["consented-patients"],
    queryFn: () => http.get<Consent[]>("/consent/patients"),
    enabled: role === "caregiver" || role === "clinician",
    select: (rows) => rows.filter((r) => r.purpose_scope.includes("rag_query")),
  });

  const upload = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > MAX_UPLOAD) throw new ApiError(413, "File exceeds 10 MB", null, null);
      if (!["application/pdf", "text/plain"].includes(file.type)) throw new ApiError(415, "Only PDF or plain-text files are accepted", null, null);
      const form = new FormData();
      form.append("file", file);
      form.append("scope", role === "pharmacist" ? "global" : "personal");
      if (role === "caregiver" && patientId) form.append("patient_id", patientId);
      return http.upload<{ document_id: string; chunks: number; approval_status: string; injection_flagged_chunks: number }>("/rag/ingest", form);
    },
  });

  const patch = (id: string, fn: (t: AssistantTurn) => AssistantTurn) => setTurns((ts) => ts.map((t) => (t.id === id ? fn(t) : t)));

  const ask = async (e: FormEvent) => {
    e.preventDefault();
    const q = question.trim();
    if (q.length < 3 || streaming) return;
    const id = crypto.randomUUID();
    setTurns((ts) => [...ts, { id, question: q, answer: "", alerts: [], citations: [], suggestions: [], disclaimer: null, error: null, done: false }]);
    setQuestion("");
    setStreaming(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const body: Record<string, string> = { question: q };
      if (role !== "patient" && patientId) body.patient_id = patientId;
      const res = await rawFetch("/rag/query", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      for await (const { event, data } of readSSE(res, controller.signal)) {
        switch (event) {
          case "ddi_alert":
            patch(id, (t) => ({ ...t, alerts: [...t.alerts, data as DDIAlert] }));
            break;
          case "citations":
            patch(id, (t) => ({ ...t, citations: data as Citation[] }));
            break;
          case "token":
            patch(id, (t) => ({ ...t, answer: t.answer + (data as { text: string }).text }));
            break;
          case "suggestion":
            patch(id, (t) => ({ ...t, suggestions: [...t.suggestions, data as SuggestionCard] }));
            break;
          case "disclaimer":
            patch(id, (t) => ({ ...t, disclaimer: (data as { text: string }).text }));
            break;
          case "error":
            patch(id, (t) => ({ ...t, error: (data as { message: string }).message }));
            break;
          case "done":
            patch(id, (t) => ({ ...t, done: true }));
            break;
          default:
            break;
        }
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === "AbortError")) {
        patch(id, (t) => ({ ...t, error: err instanceof ApiError ? err.message : "The assistant is unavailable." }));
      }
    } finally {
      patch(id, (t) => ({ ...t, done: true }));
      setStreaming(false);
      abortRef.current = null;
    }
  };

  const needsPatient = role === "caregiver";
  const canAsk = !needsPatient || Boolean(patientId);

  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
      <Card title="Clinical assistant">
        <p className="mb-4 text-sm text-slate-600">
          Answers come only from your documents and pharmacist-verified references, with citations. The assistant cannot change prescriptions or schedules.
        </p>
        {(role === "caregiver" || role === "clinician") && (
          <div className="mb-4">
            <label htmlFor="rag-patient" className="block text-sm font-medium text-slate-800">Patient</label>
            <select id="rag-patient" value={patientId} onChange={(e) => setPatientId(e.target.value)} className="mt-1 w-full rounded-[12px] border border-slate-300 bg-white px-3 py-2 text-sm">
              <option value="">{role === "clinician" ? "Knowledge base only (no patient)" : "Select a patient"}</option>
              {patients.data?.map((p) => <option key={p.patient_id} value={p.patient_id}>{p.patient_id}</option>)}
            </select>
          </div>
        )}

        <ol className="space-y-6" aria-live="polite" aria-busy={streaming}>
          {turns.map((t) => (
            <li key={t.id} className="space-y-3">
              <div className="ml-auto max-w-[85%] rounded-[12px] bg-teal-700 px-4 py-2 text-sm text-white">{t.question}</div>
              {t.alerts.map((a) => <DDIBanner key={`${a.drug_a}-${a.drug_b}`} alert={a} />)}
              <div className="prose-clinical rounded-[12px] bg-slate-50 px-4 py-3 text-sm text-slate-900">
                {t.answer ? (
                  <ReactMarkdown skipHtml disallowedElements={["img"]} rehypePlugins={[[rehypeSanitize, sanitizeSchema]]}>
                    {t.answer}
                  </ReactMarkdown>
                ) : !t.done ? <span className="text-slate-500">Searching your records…</span> : null}
              </div>
              {t.error && <Alert tone="danger">{t.error}</Alert>}
              {t.suggestions.map((s, i) => (
                <div key={i} className="rounded-[12px] border border-sky-200 bg-sky-50 p-3 text-sm">
                  <p className="font-medium">Suggested for clinician review: {s.title}</p>
                  <p className="text-slate-700">{s.rationale}</p>
                  <p className="mt-1 text-xs text-slate-600">Requires approval by: {s.requires_role.join(" or ")}. Not applied automatically.</p>
                </div>
              ))}
              {t.citations.length > 0 && (
                <div className="space-y-2">
                  <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Sources</p>
                  {t.citations.map((c) => <CitationCard key={c.index} c={c} />)}
                </div>
              )}
              {t.disclaimer && <p className="text-xs text-slate-600">{t.disclaimer}</p>}
            </li>
          ))}
        </ol>

        <form onSubmit={ask} className="mt-6 flex gap-2">
          <label htmlFor="rag-question" className="sr-only">Your question</label>
          <input
            id="rag-question"
            value={question}
            maxLength={2000}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder={canAsk ? "e.g. Can I take ibuprofen with my current medicines?" : "Select a patient first"}
            disabled={!canAsk}
            className="flex-1 rounded-[12px] border border-slate-300 px-3 py-2 text-sm focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
          />
          {streaming ? (
            <Button variant="secondary" onClick={() => abortRef.current?.abort()}>Stop</Button>
          ) : (
            <Button type="submit" disabled={!canAsk || question.trim().length < 3}>Ask</Button>
          )}
        </form>
      </Card>

      {role !== "clinician" && (
        <Card title={role === "pharmacist" ? "Add a reference monograph" : "Upload a prescription"}>
          <p className="mb-3 text-sm text-slate-600">
            {role === "pharmacist"
              ? "Monographs enter the knowledge base only after a second pharmacist approves them."
              : "PDF or text, up to 10 MB. Only you and people you share access with can search it."}
          </p>
          <input
            ref={fileRef}
            type="file"
            accept="application/pdf,text/plain"
            aria-label="Choose a file to upload"
            className="block w-full text-sm file:mr-3 file:rounded-[12px] file:border-0 file:bg-teal-50 file:px-3 file:py-2 file:text-teal-900"
            disabled={needsPatient && !patientId}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) upload.mutate(f);
            }}
          />
          <div className="mt-3 space-y-2">
            {upload.isPending && <p className="text-sm text-slate-600" role="status">Uploading and indexing…</p>}
            {upload.isError && <Alert tone="danger">{upload.error instanceof ApiError ? upload.error.message : "Upload failed"}</Alert>}
            {upload.isSuccess && (
              <Alert tone="success" title="Document indexed">
                {upload.data.chunks} passages · status: {upload.data.approval_status.replace("_", " ")}
                {upload.data.injection_flagged_chunks > 0 && ` · ${upload.data.injection_flagged_chunks} passage(s) flagged and excluded from answers`}
              </Alert>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
