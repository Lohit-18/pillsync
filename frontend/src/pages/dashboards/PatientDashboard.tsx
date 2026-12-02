import { useQuery } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import { useAuth } from "../../auth/AuthContext";
import { Alert, Badge, Card } from "../../components/ui";
import { AdherenceSummary, DoseRoster, MedicationTable, errorMessage } from "./shared";

interface Profile {
  full_name: string | null;
  blood_group: string | null;
  allergies: string[];
  chronic_conditions: string[];
  preferred_language: string;
}

export default function PatientDashboard() {
  const { me } = useAuth();
  const profile = useQuery({ queryKey: ["profile", "me"], queryFn: () => http.get<Profile>("/patients/me/profile") });
  if (!me) return null;
  return (
    <div className="grid gap-6 lg:grid-cols-3">
      <div className="space-y-6 lg:col-span-2">
        <DoseRoster patientId={me.user_id} canLog />
        <MedicationTable patientId={me.user_id} />
      </div>
      <div className="space-y-6">
        <Card title={profile.data?.full_name ? `Hello, ${profile.data.full_name}` : "My health summary"}>
          {profile.isError && <Alert tone="danger">{errorMessage(profile.error)}</Alert>}
          {profile.data && (
            <dl className="space-y-2 text-sm">
              <div><dt className="text-slate-600">Blood group</dt><dd className="font-medium">{profile.data.blood_group ?? "Not recorded"}</dd></div>
              <div>
                <dt className="text-slate-600">Allergies</dt>
                <dd className="mt-1 flex flex-wrap gap-1">{profile.data.allergies.length ? profile.data.allergies.map((a) => <Badge key={a} tone="danger">{a}</Badge>) : "None recorded"}</dd>
              </div>
              <div><dt className="text-slate-600">Conditions</dt><dd>{profile.data.chronic_conditions.join(", ") || "None recorded"}</dd></div>
            </dl>
          )}
        </Card>
        <AdherenceSummary patientId={me.user_id} />
      </div>
    </div>
  );
}
