/**
 * Cookie-authenticated API client.
 * - Tokens live only in HttpOnly cookies; JS never sees them.
 * - Every request carries X-Request-ID and the CSRF header.
 * - A 401 triggers one silent refresh (single-flight) and a replay of the request.
 */

export const API_BASE = "/api/v1";

export class ApiError extends Error {
  readonly status: number;
  readonly requestId: string | null;
  readonly retryAfter: number | null;

  constructor(status: number, message: string, requestId: string | null, retryAfter: number | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.requestId = requestId;
    this.retryAfter = retryAfter;
  }
}

type SessionListener = () => void;
const sessionExpiredListeners = new Set<SessionListener>();

export function onSessionExpired(listener: SessionListener): () => void {
  sessionExpiredListeners.add(listener);
  return () => sessionExpiredListeners.delete(listener);
}

function newRequestId(): string {
  return crypto.randomUUID();
}

function baseHeaders(extra?: HeadersInit): Headers {
  const h = new Headers(extra);
  h.set("X-Requested-With", "PillSync");
  h.set("X-Request-ID", newRequestId());
  return h;
}

let refreshInFlight: Promise<boolean> | null = null;

async function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      credentials: "include",
      headers: baseHeaders(),
    })
      .then((r) => r.ok)
      .catch(() => false)
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

const NO_REFRESH_PATHS = ["/auth/login", "/auth/refresh", "/auth/totp/verify", "/auth/totp/enroll", "/auth/register"];

async function toApiError(res: Response): Promise<ApiError> {
  let message = res.statusText || "Request failed";
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body.detail === "string") message = body.detail;
    else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg?: string }) => d.msg ?? "").join("; ");
  } catch {
    /* non-JSON error body */
  }
  const ra = res.headers.get("Retry-After");
  return new ApiError(res.status, message, res.headers.get("X-Request-ID"), ra ? Number(ra) : null);
}

/** Low-level fetch with auth semantics; returns the raw Response (used for SSE streaming). */
export async function rawFetch(path: string, init: RequestInit = {}, allowRefresh = true): Promise<Response> {
  const doFetch = () =>
    fetch(`${API_BASE}${path}`, { ...init, credentials: "include", headers: baseHeaders(init.headers) });
  let res = await doFetch();
  if (res.status === 401 && allowRefresh && !NO_REFRESH_PATHS.some((p) => path.startsWith(p))) {
    if (await refreshSession()) {
      res = await doFetch();
    } else {
      sessionExpiredListeners.forEach((l) => l());
    }
  }
  if (!res.ok) throw await toApiError(res);
  return res;
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init;
  const headers = new Headers(rest.headers);
  let body = rest.body;
  if (json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(json);
  }
  const res = await rawFetch(path, { ...rest, headers, body });
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const http = {
  get: <T>(path: string) => api<T>(path),
  post: <T>(path: string, json?: unknown) => api<T>(path, { method: "POST", json }),
  put: <T>(path: string, json?: unknown) => api<T>(path, { method: "PUT", json }),
  patch: <T>(path: string, json?: unknown) => api<T>(path, { method: "PATCH", json }),
  del: <T>(path: string) => api<T>(path, { method: "DELETE" }),
  upload: <T>(path: string, form: FormData) => api<T>(path, { method: "POST", body: form }),
};

/** Parse a text/event-stream body produced by POST endpoints (EventSource cannot POST). */
export async function* readSSE(res: Response, signal?: AbortSignal): AsyncGenerator<{ event: string; data: unknown }> {
  if (!res.body) return;
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    while (true) {
      if (signal?.aborted) return;
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      let sep: number;
      while ((sep = buffer.indexOf("\n\n")) !== -1) {
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        let event = "message";
        const dataLines: string[] = [];
        for (const line of frame.split("\n")) {
          if (line.startsWith("event:")) event = line.slice(6).trim();
          else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
        }
        if (dataLines.length === 0) continue;
        try {
          yield { event, data: JSON.parse(dataLines.join("\n")) as unknown };
        } catch {
          yield { event, data: dataLines.join("\n") };
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}
