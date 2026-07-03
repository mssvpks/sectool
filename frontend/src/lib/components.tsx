import React from "react";
import { X } from "lucide-react";
import { severityClass } from "./api";
import type { Alert } from "./types";

export function MetricCard({ label, value, icon, tone }: { label: string; value: string | number; icon: React.ReactNode; tone: string }) {
  return (
    <section className={`metric ${tone}`}>
      <div className="metric-icon">{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
    </section>
  );
}

export function Toast({ message, type, onClose }: { message: string; type: "success" | "error" | "info"; onClose: () => void }) {
  React.useEffect(() => { const t = setTimeout(onClose, 4000); return () => clearTimeout(t); }, []);
  return (
    <div className={`toast toast-${type}`}>
      <span>{message}</span>
      <button onClick={onClose}><X size={14} /></button>
    </div>
  );
}

export function useToast() {
  const [toast, setToast] = React.useState<{ message: string; type: "success" | "error" | "info" } | null>(null);
  const show = (message: string, type: "success" | "error" | "info" = "success") => setToast({ message, type });
  const clear = () => setToast(null);
  return { toast, show, clear };
}

export function AlertPanel({ alerts, expanded = false }: { alerts: Alert[]; expanded?: boolean }) {
  const [pageSize, setPageSize] = React.useState(expanded ? 50 : 5);
  const shown = alerts.slice(0, pageSize);
  const hasMore = pageSize < alerts.length;
  return (
    <div className="panel">
      <div className="panel-title"><h2>Priority alerts</h2><span>{alerts.length} total</span></div>
      <div className="alert-list">
        {shown.map(a => (
          <article className="alert-row" key={a.id}>
            <span className={severityClass(a.severity)}>{a.severity}</span>
            <div><strong>{a.title}</strong><p>{a.asset_hostname} | {a.source} | {a.status}</p><small>{a.details}</small></div>
          </article>
        ))}
      </div>
      {hasMore && (
        <div style={{ padding: "10px 16px", textAlign: "center", borderTop: "1px solid var(--border)" }}>
          <button className="ghost small" onClick={() => setPageSize(s => s + 50)}>
            Show more ({shown.length} of {alerts.length})
          </button>
        </div>
      )}
    </div>
  );
}
