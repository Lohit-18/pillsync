import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, http } from "../lib/apiClient";
import type { LoginResponse, TotpEnrollment } from "../lib/types";
import { Alert, Button, Card, Field } from "../components/ui";

type Step = "credentials" | "enroll" | "totp";

export default function LoginPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [step, setStep] = useState<Step>("credentials");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useBackup, setUseBackup] = useState(false);
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const finish = async () => {
    await qc.invalidateQueries({ queryKey: ["me"] });
    navigate("/", { replace: true });
  };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  const submitCredentials = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const res = await http.post<LoginResponse>("/auth/login", { email, password });
      setPassword("");
      if (res.status === "authenticated") return finish();
      if (res.status === "mfa_enrollment_required") {
        setEnrollment(await http.post<TotpEnrollment>("/auth/totp/enroll"));
        setStep("enroll");
      } else {
        setStep("totp");
      }
    });
  };

  const submitTotp = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await http.post<LoginResponse>("/auth/totp/verify", useBackup ? { backup_code: code.trim().toUpperCase() } : { code: code.trim() });
      setEnrollment(null);
      await finish();
    });
  };

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4">
      <h1 className="mb-6 text-center text-2xl font-semibold text-teal-800">PillSync</h1>
      <Card title={step === "credentials" ? "Sign in" : step === "enroll" ? "Set up two-factor authentication" : "Two-factor verification"}>
        {error && <div className="mb-4"><Alert tone="danger">{error}</Alert></div>}

        {step === "credentials" && (
          <form onSubmit={submitCredentials} className="space-y-4" noValidate>
            <Field label="Email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
            <Field label="Password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            <Button type="submit" className="w-full" disabled={busy || !email || !password}>{busy ? "Signing in…" : "Sign in"}</Button>
          </form>
        )}

        {step === "enroll" && enrollment && (
          <div className="space-y-4 text-sm">
            <p>Your role requires an authenticator app. Add this account using the setup key below, then enter the 6-digit code.</p>
            <div className="rounded-[12px] bg-slate-50 p-3">
              <p className="text-xs font-medium text-slate-600">Setup key</p>
              <p className="break-all font-mono text-sm tracking-wider">{enrollment.secret}</p>
              <a className="mt-2 inline-block text-teal-800 underline" href={enrollment.provisioning_uri}>Open in authenticator app</a>
            </div>
            <div>
              <p className="font-medium">Recovery codes — save these now, they will not be shown again:</p>
              <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs">
                {enrollment.backup_codes.map((c) => <li key={c} className="rounded bg-slate-100 px-2 py-1">{c}</li>)}
              </ul>
            </div>
            <Button className="w-full" onClick={() => setStep("totp")}>I have saved my codes</Button>
          </div>
        )}

        {step === "totp" && (
          <form onSubmit={submitTotp} className="space-y-4" noValidate>
            <Field
              label={useBackup ? "Recovery code" : "Authenticator code"}
              inputMode={useBackup ? "text" : "numeric"}
              autoComplete="one-time-code"
              maxLength={useBackup ? 11 : 6}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              hint={useBackup ? "Format: XXXXX-XXXXX. Each code works once." : "Enter the 6-digit code from your app."}
            />
            <Button type="submit" className="w-full" disabled={busy || code.length < 6}>{busy ? "Verifying…" : "Verify"}</Button>
            <Button variant="ghost" className="w-full" onClick={() => { setUseBackup(!useBackup); setCode(""); }}>
              {useBackup ? "Use authenticator code instead" : "Use a recovery code"}
            </Button>
          </form>
        )}
      </Card>
    </main>
  );
}
