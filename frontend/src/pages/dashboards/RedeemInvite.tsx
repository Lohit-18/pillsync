import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { http } from "../../lib/apiClient";
import { Alert, Button, Card, Field } from "../../components/ui";
import { errorMessage } from "./shared";

export default function RedeemInvite() {
  const qc = useQueryClient();
  const [grantId, setGrantId] = useState("");
  const [otp, setOtp] = useState("");
  const redeem = useMutation({
    mutationFn: () => http.post("/consent/redeem", { grant_id: grantId.trim(), otp: otp.trim() }),
    onSuccess: () => {
      setGrantId("");
      setOtp("");
      void qc.invalidateQueries({ queryKey: ["consented-patients"] });
    },
  });
  return (
    <Card title="Add a patient with their code">
      <div className="space-y-3">
        <Field label="Invite ID" value={grantId} onChange={(e) => setGrantId(e.target.value)} />
        <Field label="6-digit code" inputMode="numeric" maxLength={6} value={otp} onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))} />
        {redeem.isError && <Alert tone="danger">{errorMessage(redeem.error)}</Alert>}
        {redeem.isSuccess && <Alert tone="success">Access granted.</Alert>}
        <Button disabled={grantId.length !== 36 || otp.length !== 6 || redeem.isPending} onClick={() => redeem.mutate()}>Redeem</Button>
      </div>
    </Card>
  );
}
