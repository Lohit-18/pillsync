import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { http } from "../lib/apiClient";
import { Badge, Button } from "./ui";

interface Notice {
  id: string;
  kind: string;
  title: string;
  body: string;
  severity: "info" | "warning" | "high";
  created_at: string;
}

export default function NotificationBell() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [unread, setUnread] = useState(0);
  const inbox = useQuery({ queryKey: ["notifications"], queryFn: () => http.get<Notice[]>("/notifications") });

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retry: number | undefined;
    let attempts = 0;
    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/api/v1/ws/notifications`);
      ws.onopen = () => { attempts = 0; };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(String(ev.data)) as Notice | { kind: "ping" };
        if (msg.kind === "ping") return;
        qc.setQueryData<Notice[]>(["notifications"], (cur) => [msg as Notice, ...(cur ?? [])].slice(0, 100));
        setUnread((n) => n + 1);
      };
      ws.onclose = () => {
        attempts += 1;
        retry = window.setTimeout(connect, Math.min(30_000, 1000 * 2 ** attempts));
      };
    };
    connect();
    return () => {
      window.clearTimeout(retry);
      if (ws) {
        ws.onclose = null;
        ws.close();
      }
    };
  }, [qc]);

  return (
    <div className="relative">
      <Button variant="ghost" aria-expanded={open} aria-haspopup="true" onClick={() => { setOpen(!open); setUnread(0); }}>
        Alerts {unread > 0 && <Badge tone="danger">{unread}</Badge>}
      </Button>
      {open && (
        <div className="absolute right-0 z-10 mt-2 w-80 rounded-[12px] border border-slate-200 bg-white p-2 shadow-lg" role="region" aria-label="Notifications">
          <ul className="max-h-96 divide-y divide-slate-100 overflow-y-auto">
            {inbox.data?.length ? (
              inbox.data.map((n) => (
                <li key={n.id} className="p-2 text-sm">
                  <div className="flex items-center gap-2">
                    <Badge tone={n.severity === "high" ? "critical" : n.severity === "warning" ? "warning" : "info"}>{n.kind.replace("_", " ")}</Badge>
                    <span className="font-medium">{n.title}</span>
                  </div>
                  <p className="text-slate-700">{n.body}</p>
                  <p className="text-xs text-slate-500">{new Date(n.created_at).toLocaleString()}</p>
                </li>
              ))
            ) : (
              <li className="p-2 text-sm text-slate-600">No notifications.</li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}
