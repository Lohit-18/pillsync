import type { ReactNode } from "react";
import { BrowserRouter, Navigate, NavLink, Outlet, Route, Routes } from "react-router";
import { useAuth } from "../auth/AuthContext";
import type { Role } from "../lib/types";
import LoginPage from "../pages/LoginPage";
import PatientDashboard from "../pages/dashboards/PatientDashboard";
import CaregiverDashboard from "../pages/dashboards/CaregiverDashboard";
import ClinicianDashboard from "../pages/dashboards/ClinicianDashboard";
import PharmacistDashboard from "../pages/dashboards/PharmacistDashboard";
import AdminDashboard from "../pages/dashboards/AdminDashboard";
import AuditorDashboard from "../pages/dashboards/AuditorDashboard";
import ClinicalRagAssistant from "../components/ClinicalRagAssistant";
import ConsentAndErasureManager from "../components/ConsentAndErasureManager";
import AuditChainVerifier from "../components/AuditChainVerifier";
import NotificationBell from "../components/NotificationBell";
import { Button, cx } from "../components/ui";

const HOME: Record<Role, string> = {
  patient: "/patient",
  caregiver: "/caregiver",
  clinician: "/clinician",
  pharmacist: "/pharmacist",
  super_admin: "/admin",
  compliance_auditor: "/audit",
};

const NAV: Record<Role, Array<{ to: string; label: string }>> = {
  patient: [
    { to: "/patient", label: "Today" },
    { to: "/patient/assistant", label: "Assistant" },
    { to: "/patient/privacy", label: "Sharing & privacy" },
  ],
  caregiver: [{ to: "/caregiver", label: "My patients" }, { to: "/caregiver/assistant", label: "Assistant" }],
  clinician: [{ to: "/clinician", label: "Patients" }, { to: "/clinician/assistant", label: "Assistant" }],
  pharmacist: [{ to: "/pharmacist", label: "Verification queue" }, { to: "/pharmacist/assistant", label: "Assistant" }],
  super_admin: [{ to: "/admin", label: "Platform" }],
  compliance_auditor: [{ to: "/audit", label: "Ledger" }, { to: "/audit/verify", label: "Chain verification" }],
};

/** Strict per-role gate: a role can only render routes that list it — everything else redirects home. */
function RequireRole({ allow, children }: { allow: Role[]; children: ReactNode }) {
  const { me, loading } = useAuth();
  if (loading) return <p className="p-8 text-sm text-slate-600" role="status">Loading…</p>;
  if (!me) return <Navigate to="/login" replace />;
  if (!allow.includes(me.role)) return <Navigate to={HOME[me.role]} replace />;
  return <>{children}</>;
}

function Shell() {
  const { me, logout } = useAuth();
  if (!me) return <Navigate to="/login" replace />;
  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-6">
            <span className="text-lg font-semibold text-teal-800">PillSync</span>
            <nav aria-label="Primary" className="flex gap-1">
              {NAV[me.role].map((n) => (
                <NavLink
                  key={n.to}
                  to={n.to}
                  end
                  className={({ isActive }) =>
                    cx("rounded-[12px] px-3 py-2 text-sm font-medium", isActive ? "bg-teal-50 text-teal-900" : "text-slate-700 hover:bg-slate-100")
                  }
                >
                  {n.label}
                </NavLink>
              ))}
            </nav>
          </div>
          <div className="flex items-center gap-3">
            <NotificationBell />
            <span className="hidden text-sm text-slate-600 sm:inline">{me.email} · {me.role.replace("_", " ")}</span>
            <Button variant="secondary" onClick={() => void logout()}>Sign out</Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        <Outlet />
      </main>
    </div>
  );
}

function HomeRedirect() {
  const { me, loading } = useAuth();
  if (loading) return <p className="p-8 text-sm text-slate-600" role="status">Loading…</p>;
  return <Navigate to={me ? HOME[me.role] : "/login"} replace />;
}

export default function RoleDashboardRouter() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/" element={<HomeRedirect />} />
        <Route element={<Shell />}>
          <Route path="/patient" element={<RequireRole allow={["patient"]}><PatientDashboard /></RequireRole>} />
          <Route path="/patient/assistant" element={<RequireRole allow={["patient"]}><ClinicalRagAssistant /></RequireRole>} />
          <Route path="/patient/privacy" element={<RequireRole allow={["patient"]}><ConsentAndErasureManager /></RequireRole>} />

          <Route path="/caregiver" element={<RequireRole allow={["caregiver"]}><CaregiverDashboard /></RequireRole>} />
          <Route path="/caregiver/assistant" element={<RequireRole allow={["caregiver"]}><ClinicalRagAssistant /></RequireRole>} />

          <Route path="/clinician" element={<RequireRole allow={["clinician"]}><ClinicianDashboard /></RequireRole>} />
          <Route path="/clinician/assistant" element={<RequireRole allow={["clinician"]}><ClinicalRagAssistant /></RequireRole>} />

          <Route path="/pharmacist" element={<RequireRole allow={["pharmacist"]}><PharmacistDashboard /></RequireRole>} />
          <Route path="/pharmacist/assistant" element={<RequireRole allow={["pharmacist"]}><ClinicalRagAssistant /></RequireRole>} />

          <Route path="/admin" element={<RequireRole allow={["super_admin"]}><AdminDashboard /></RequireRole>} />

          <Route path="/audit" element={<RequireRole allow={["compliance_auditor"]}><AuditorDashboard /></RequireRole>} />
          <Route path="/audit/verify" element={<RequireRole allow={["compliance_auditor"]}><AuditChainVerifier /></RequireRole>} />
        </Route>
        <Route path="*" element={<HomeRedirect />} />
      </Routes>
    </BrowserRouter>
  );
}
