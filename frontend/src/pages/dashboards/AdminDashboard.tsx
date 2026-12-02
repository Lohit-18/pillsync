import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import type { Role } from "../../lib/types";
import { Alert, Badge, Button, Card, Field } from "../../components/ui";
import { errorMessage } from "./shared";

interface AdminUser {
  id: string;
  email_masked: string;
  role: Role;
  is_active: boolean;
  totp_enabled: boolean;
  locked_until: string | null;
  created_at: string;
}
type StaffRole = Exclude<Role, "patient">;

export default function AdminDashboard() {
  const qc = useQueryClient();
  const metrics = useQuery({ queryKey: ["admin-metrics"], queryFn: () => http.get<Record<string, unknown>>("/admin/metrics") });
  const users = useQuery({ queryKey: ["admin-users"], queryFn: () => http.get<AdminUser[]>("/admin/users") });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<StaffRole>("clinician");
  const [provisioned, setProvisioned] = useState<{ temporary_password: string } | null>(null);

  const toggle = useMutation({
    mutationFn: (u: AdminUser) => http.patch(`/admin/users/${u.id}/active`, { is_active: !u.is_active }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["admin-users"] }),
  });
  const provision = useMutation({
    mutationFn: () => http.post<{ temporary_password: string }>("/admin/users", { email, role }),
    onSuccess: (r) => {
      setProvisioned(r);
      setEmail("");
      void qc.invalidateQueries({ queryKey: ["admin-users"] });
    },
  });

  return (
    <div className="space-y-6">
      <Alert tone="info">Administrator views are PHI-blinded: you see masked identities and aggregate metrics only.</Alert>
      <Card title="Platform metrics">
        {metrics.isError && <Alert tone="danger">{errorMessage(metrics.error)}</Alert>}
        {metrics.data && (
          <dl className="grid grid-cols-2 gap-4 text-sm md:grid-cols-4">
            {Object.entries(metrics.data).map(([k, v]) => (
              <div key={k} className="rounded-[12px] bg-slate-50 p-3">
                <dt className="text-xs uppercase tracking-wide text-slate-600">{k.replace(/_/g, " ")}</dt>
                <dd className="mt-1 break-words font-mono text-sm">{typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "–")}</dd>
              </div>
            ))}
          </dl>
        )}
      </Card>
      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        <Card title="Users">
          {users.isError && <Alert tone="danger">{errorMessage(users.error)}</Alert>}
          {toggle.isError && <Alert tone="danger">{errorMessage(toggle.error)}</Alert>}
          <table className="w-full text-left text-sm">
            <thead className="text-slate-600">
              <tr><th className="py-2">User</th><th>Role</th><th>2FA</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody>
              {users.data?.map((u) => (
                <tr key={u.id} className="border-t border-slate-100">
                  <td className="py-2 font-mono text-xs">{u.email_masked}</td>
                  <td>{u.role.replace("_", " ")}</td>
                  <td>{u.totp_enabled ? <Badge tone="success">on</Badge> : <Badge>off</Badge>}</td>
                  <td>{u.is_active ? <Badge tone="success">active</Badge> : <Badge tone="danger">disabled</Badge>}</td>
                  <td className="text-right">
                    <Button variant="secondary" disabled={toggle.isPending} onClick={() => toggle.mutate(u)}>{u.is_active ? "Disable" : "Enable"}</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Provision staff account">
          <div className="space-y-3">
            <Field label="Work email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            <div className="space-y-1">
              <label htmlFor="prov-role" className="block text-sm font-medium">Role</label>
              <select id="prov-role" value={role} onChange={(e) => setRole(e.target.value as StaffRole)} className="w-full rounded-[12px] border border-slate-300 px-3 py-2 text-sm">
                <option value="caregiver">Caregiver</option>
                <option value="clinician">Clinician</option>
                <option value="pharmacist">Pharmacist</option>
                <option value="compliance_auditor">Compliance auditor</option>
                <option value="super_admin">Super admin</option>
              </select>
            </div>
            {provision.isError && <Alert tone="danger">{errorMessage(provision.error)}</Alert>}
            {provisioned && (
              <Alert tone="warning" title="Temporary password (shown once)">
                <span className="break-all font-mono">{provisioned.temporary_password}</span>
              </Alert>
            )}
            <Button disabled={!email || provision.isPending} onClick={() => provision.mutate()}>Create account</Button>
          </div>
        </Card>
      </div>
    </div>
  );
}
