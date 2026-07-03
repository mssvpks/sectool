import React from "react";
import { Plus, Eye, Trash2, MonitorX, Download, ClipboardList, RefreshCw } from "lucide-react";
import { useApi, apiFetch, fmtDate, API_BASE } from "../lib/api";
import { Toast } from "../lib/components";
import type { Incident, IncidentTimelineEntry, Rule, Report, WebhookConfig } from "../lib/types";

export function IncidentsView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const incidents = useApi<Incident[]>("/api/incidents", [], token, refresh);
  const [filter, setFilter] = React.useState<"all" | "Open" | "In Progress" | "Resolved" | "Closed">("all");
  const [form, setForm] = React.useState({ title: "", severity: "Medium", status: "Open", owner: "SOC", summary: "" });

  const filtered = filter === "all" ? incidents.data : incidents.data.filter(i => i.status === filter);

  async function create() {
    try {
      await apiFetch("POST", "/api/incidents", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Incident created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  if (selected !== null) {
    const inc = incidents.data.find(i => i.id === selected);
    if (inc) return <IncidentDetailView incident={inc} token={token} onBack={() => { setSelected(null); setRefresh(v => v + 1); }} />;
  }

  const SEV_COLORS: Record<string, string> = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
  const STATUS_COLORS: Record<string, string> = { Open: "critical", "In Progress": "amber", Resolved: "low", Closed: "low" };

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions">
        <div className="tab-bar" style={{ margin: 0, borderBottom: "none" }}>
          {(["all", "Open", "In Progress", "Resolved", "Closed"] as const).map(s => (
            <button key={s} className={filter === s ? "tab active" : "tab"} onClick={() => setFilter(s)}>{s === "all" ? "All" : s}</button>
          ))}
        </div>
        <div style={{ flex: 1 }} />
        <button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Incident</button>
      </div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Title<input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} /></label>
              <label>Severity<select value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>{["Critical","High","Medium","Low"].map(s => <option key={s}>{s}</option>)}</select></label>
            </div>
            <div className="form-row">
              <label>Owner<input value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} /></label>
              <label>Status<select value={form.status} onChange={e => setForm(f => ({ ...f, status: e.target.value }))}>{["Open","In Progress","Resolved","Closed"].map(s => <option key={s}>{s}</option>)}</select></label>
            </div>
            <label>Summary<textarea value={form.summary} onChange={e => setForm(f => ({ ...f, summary: e.target.value }))} rows={3} /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Title</th><th>Severity</th><th>Status</th><th>Owner</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {filtered.map(inc => (
              <tr key={inc.id} className="edr-proc-row">
                <td style={{ fontWeight: 600 }}>{inc.title}</td>
                <td><span className={`pill ${SEV_COLORS[inc.severity] ?? "medium"}`}>{inc.severity}</span></td>
                <td><span className={`pill ${STATUS_COLORS[inc.status] ?? "medium"}`}>{inc.status}</span></td>
                <td>{inc.owner}</td>
                <td className="muted">{fmtDate(inc.created_at)}</td>
                <td><button className="ghost" onClick={() => setSelected(inc.id)}><Eye size={13} />View</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No incidents found.</p>}
      </div>
    </div>
  );
}

export function IncidentDetailView({ incident, token, onBack }: { incident: Incident; token: string; onBack: () => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const timeline = useApi<IncidentTimelineEntry[]>(`/api/incidents/${incident.id}/timeline`, [], token, refresh);
  const [edit, setEdit] = React.useState({ status: incident.status, severity: incident.severity, owner: incident.owner });
  const [note, setNote] = React.useState("");
  const [noteType, setNoteType] = React.useState("note");

  async function saveEdit() {
    try {
      await apiFetch("PATCH", `/api/incidents/${incident.id}`, token, edit);
      setToast({ msg: "Incident updated", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function addNote() {
    if (!note.trim()) return;
    try {
      await apiFetch("POST", `/api/incidents/${incident.id}/timeline`, token, { event_type: noteType, body: note });
      setNote(""); setRefresh(v => v + 1); setToast({ msg: "Entry added", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  const EVENT_COLORS: Record<string, string> = { note: "#2563eb", status_change: "#d97706", escalation: "#dc2626", action: "#7c3aed", resolution: "#16a34a" };

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <button className="ghost" style={{ marginBottom: 12 }} onClick={onBack}>← Back to Incidents</button>
      <div className="grid two" style={{ display: "grid", gap: 16, gridTemplateColumns: "1fr 1fr" }}>
        <div className="panel">
          <div className="panel-title"><h2>{incident.title}</h2></div>
          <p className="muted" style={{ marginBottom: 12 }}>{incident.summary}</p>
          <div className="admin-form">
            <div className="form-row">
              <label>Status
                <select value={edit.status} onChange={e => setEdit(s => ({ ...s, status: e.target.value }))}>
                  {["Open","In Progress","Resolved","Closed"].map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
              <label>Severity
                <select value={edit.severity} onChange={e => setEdit(s => ({ ...s, severity: e.target.value }))}>
                  {["Critical","High","Medium","Low"].map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
            </div>
            <label>Owner<input value={edit.owner} onChange={e => setEdit(s => ({ ...s, owner: e.target.value }))} /></label>
            <div className="form-actions"><button className="primary" onClick={saveEdit}>Save Changes</button></div>
          </div>
        </div>
        <div className="panel">
          <div className="panel-title"><h2>Add Timeline Entry</h2></div>
          <div className="admin-form">
            <label>Type
              <select value={noteType} onChange={e => setNoteType(e.target.value)}>
                {["note","status_change","escalation","action","resolution"].map(t => <option key={t}>{t}</option>)}
              </select>
            </label>
            <label>Entry<textarea value={note} onChange={e => setNote(e.target.value)} rows={3} placeholder="Describe what happened, actions taken, or findings…" /></label>
            <div className="form-actions"><button className="primary" onClick={addNote}>Add Entry</button></div>
          </div>
        </div>
      </div>
      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-title"><h2>Timeline</h2><span>{timeline.data.length} entries</span></div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "8px 0" }}>
          {timeline.data.map(entry => (
            <div key={entry.id} style={{ display: "flex", gap: 12, padding: "10px 16px", borderLeft: `3px solid ${EVENT_COLORS[entry.event_type] ?? "#94a3b8"}`, background: "rgba(255,255,255,0.02)", borderRadius: "0 6px 6px 0" }}>
              <div style={{ flex: 1 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
                  <span style={{ fontSize: 11, fontWeight: 700, color: EVENT_COLORS[entry.event_type] ?? "#94a3b8", textTransform: "uppercase" }}>{entry.event_type}</span>
                  <span className="muted" style={{ fontSize: 11 }}>by {entry.author_email}</span>
                  <span className="muted" style={{ fontSize: 11, marginLeft: "auto" }}>{fmtDate(entry.created_at)}</span>
                </div>
                <p style={{ margin: 0, fontSize: 13 }}>{entry.body}</p>
              </div>
            </div>
          ))}
          {timeline.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 16 }}>No timeline entries yet.</p>}
        </div>
      </div>
    </div>
  );
}

export function RulesPanel({ rules, token, onChange }: { rules: Rule[]; token: string; onChange: () => void }) {
  const [name, setName] = React.useState("High memory utilization");
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);

  async function addRule() {
    await apiFetch("POST", "/api/rules", token, { name, source: "Telemetry", severity: "Medium", metric: "memory_percent", operator: ">=", threshold: 85, enabled: true });
    setName(""); onChange();
  }

  async function deleteRule(id: number) {
    if (!confirm("Delete this detection rule?")) return;
    try {
      await apiFetch("DELETE", `/api/rules/${id}`, token);
      onChange(); setToast({ msg: "Rule deleted", type: "success" });
    } catch (err: unknown) { setToast({ msg: err instanceof Error ? err.message : String(err), type: "error" }); }
  }

  return (
    <section className="grid two">
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel">
        <div className="panel-title"><h2>Detection rules</h2><span>{rules.length} rules</span></div>
        <div className="compact-list">{rules.map(r => (
          <p key={r.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <span><strong>{r.name}</strong> {r.metric} {r.operator} {r.threshold} | {r.severity}</span>
            <button className="ghost" style={{ padding: "2px 6px", color: "#dc2626" }} onClick={() => deleteRule(r.id)}><Trash2 size={13} /></button>
          </p>
        ))}</div>
      </div>
      <div className="panel action-panel">
        <h2>Create rule</h2>
        <input value={name} onChange={e => setName(e.target.value)} />
        <button className="primary" onClick={addRule}><ClipboardList size={17} />Add memory rule</button>
      </div>
    </section>
  );
}

export function ReportsPanel({ report, incidents, token }: { report: Report; incidents: Incident[]; token: string }) {
  function exportFindings() { window.open(`${API_BASE}/api/findings/export.csv?token=${token}`, "_blank"); }
  function exportAlerts() { window.open(`${API_BASE}/api/alerts/export.csv?token=${token}`, "_blank"); }
  return (
    <div>
      <div className="panel-actions" style={{ marginBottom: 12 }}>
        <button className="primary" onClick={() => fetch(`${API_BASE}/api/findings/export.csv`, { headers: { Authorization: `Bearer ${token}` } }).then(r => r.blob()).then(b => { const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "findings.csv"; a.click(); })}><Download size={15} />Export Findings CSV</button>
        <button className="primary" onClick={() => fetch(`${API_BASE}/api/alerts/export.csv`, { headers: { Authorization: `Bearer ${token}` } }).then(r => r.blob()).then(b => { const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "alerts.csv"; a.click(); })}><Download size={15} />Export Alerts CSV</button>
      </div>
      <section className="grid two">
        <div className="panel">
          <div className="panel-title"><h2>Executive risk summary</h2><span>{report.top_risks.length} top risks</span></div>
          <div className="compact-list">{report.top_risks.map(r => <p key={r}>{r}</p>)}</div>
          {Object.keys(report.finding_count_by_severity).length > 0 && (
            <div style={{ marginTop: 12 }}>
              <p className="muted" style={{ marginBottom: 4, fontSize: 11 }}>Findings by severity</p>
              {Object.entries(report.finding_count_by_severity).map(([s, n]) => <p key={s}><span className={`pill ${s.toLowerCase()}`}>{s}</span> {n}</p>)}
            </div>
          )}
        </div>
        <div className="panel">
          <div className="panel-title"><h2>Recent incidents</h2><span>{incidents.length} records</span></div>
          <div className="compact-list">{incidents.slice(0, 10).map(i => <p key={i.id}><strong>{i.title}</strong> <span className={`pill ${i.severity.toLowerCase()}`}>{i.severity}</span> {i.status} · {i.owner}</p>)}</div>
        </div>
      </section>
    </div>
  );
}

export function WebhooksPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const hooks = useApi<WebhookConfig[]>("/api/admin/webhooks", [], token, refresh);
  const [form, setForm] = React.useState({ name: "Slack", url: "", secret: "", enabled: true, notify_critical: true, notify_high: true, notify_medium: false });

  async function create() {
    try {
      await apiFetch("POST", "/api/admin/webhooks", token, form);
      setRefresh(v => v + 1); setShowForm(false); showToast("Webhook created");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function toggle(hook: WebhookConfig) {
    try {
      await apiFetch("PUT", `/api/admin/webhooks/${hook.id}`, token, { enabled: !hook.enabled });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function remove(id: number) {
    try {
      await apiFetch("DELETE", `/api/admin/webhooks/${id}`, token);
      setRefresh(v => v + 1); showToast("Webhook deleted");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  return (
    <div>
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Webhook</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Webhook URL<input value={form.url} onChange={e => setForm(f => ({ ...f, url: e.target.value }))} placeholder="https://hooks.slack.com/..." /></label>
            </div>
            <label>Secret / Bearer Token (optional)<input value={form.secret} onChange={e => setForm(f => ({ ...f, secret: e.target.value }))} /></label>
            <div className="form-row">
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_critical} onChange={e => setForm(f => ({ ...f, notify_critical: e.target.checked }))} /> Notify Critical</label>
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_high} onChange={e => setForm(f => ({ ...f, notify_high: e.target.checked }))} /> Notify High</label>
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_medium} onChange={e => setForm(f => ({ ...f, notify_medium: e.target.checked }))} /> Notify Medium</label>
            </div>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Name</th><th>URL</th><th>Triggers</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {hooks.data.map(h => (
              <tr key={h.id} className="edr-proc-row">
                <td style={{ fontWeight: 600 }}>{h.name}</td>
                <td className="muted" style={{ fontSize: 12, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis" }}>{h.url}</td>
                <td style={{ fontSize: 12 }}>{[h.notify_critical && "Critical", h.notify_high && "High", h.notify_medium && "Medium"].filter(Boolean).join(", ")}</td>
                <td><span className={`pill ${h.enabled ? "low" : "medium"}`}>{h.enabled ? "Active" : "Disabled"}</span></td>
                <td style={{ display: "flex", gap: 6 }}>
                  <button className="ghost" onClick={() => toggle(h)}>{h.enabled ? <MonitorX size={13} /> : <Eye size={13} />}{h.enabled ? "Disable" : "Enable"}</button>
                  <button className="ghost" onClick={() => remove(h.id)}><Trash2 size={13} />Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {hooks.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No webhooks configured. Add one above to receive real-time alert notifications.</p>}
      </div>
    </div>
  );
}
