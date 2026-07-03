import React from "react";
import { BarChart3, Users, Layers, Bell, Plus, Trash2, ChevronUp, ChevronDown } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { useToast } from "../lib/components";

type OncallScheduleT = { id: number; name: string; timezone: string; escalation_policy_name: string | null; layers: any[]; created_at: string };
type OncallPageT = { id: number; schedule_id: number | null; title: string; severity: string; notified_user: string | null; status: string; escalation_level: number; acknowledged_at: string | null; resolved_at: string | null; created_at: string };
type EscalationPolicyT = { id: number; name: string; description: string | null; steps: any[]; repeat_count: number };

export function OnCallView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"overview" | "schedules" | "policies" | "pages">("overview");
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "overview" ? "active" : ""} onClick={() => setTab("overview")}><BarChart3 size={15} />Overview</button>
        <button className={tab === "schedules" ? "active" : ""} onClick={() => setTab("schedules")}><Users size={15} />Schedules</button>
        <button className={tab === "policies" ? "active" : ""} onClick={() => setTab("policies")}><Layers size={15} />Escalation Policies</button>
        <button className={tab === "pages" ? "active" : ""} onClick={() => setTab("pages")}><Bell size={15} />Pages</button>
      </div>
      {tab === "overview" && <OnCallOverviewTab token={token} />}
      {tab === "schedules" && <OnCallSchedulesTab token={token} isAdmin={isAdmin} />}
      {tab === "policies" && <OnCallPoliciesTab token={token} isAdmin={isAdmin} />}
      {tab === "pages" && <OnCallPagesTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

export function OnCallOverviewTab({ token }: { token: string }) {
  const ov = useApi<any>("/api/oncall/overview", null, token);
  const d = ov.data;
  if (!d) return <p className="muted">Loading…</p>;
  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginBottom: 20 }}>
        <div className="metric-card"><div className="metric-value">{d.total_schedules}</div><div className="metric-label">Schedules</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: d.open_pages > 0 ? "#ef4444" : undefined }}>{d.open_pages}</div><div className="metric-label">Open Pages</div></div>
        <div className="metric-card"><div className="metric-value">{d.current_oncall?.length ?? 0}</div><div className="metric-label">Active Rotations</div></div>
      </div>
      <h3 style={{ marginBottom: 12 }}>Currently On-Call</h3>
      {d.current_oncall?.length === 0 && <p className="muted">No schedules configured.</p>}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
        {(d.current_oncall ?? []).map((item: any) => (
          <div key={item.schedule} className="card" style={{ padding: "14px 16px" }}>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 4 }}>{item.schedule}</div>
            <div style={{ fontWeight: 700, fontSize: 16 }}>{item.user ?? <span className="muted">No one</span>}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function OnCallSchedulesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const schedules = useApi<OncallScheduleT[]>("/api/oncall/schedules", [], token, refresh);
  const policies = useApi<EscalationPolicyT[]>("/api/oncall/policies", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [layerForm, setLayerForm] = React.useState<Record<string, any>>({});
  const [showLayerForm, setShowLayerForm] = React.useState<number | null>(null);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function create() {
    try { await apiFetch("POST", "/api/oncall/schedules", token, form); show("Schedule created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete schedule?")) return;
    try { await apiFetch("DELETE", `/api/oncall/schedules/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function addLayer(scheduleId: number) {
    try {
      await apiFetch("POST", `/api/oncall/schedules/${scheduleId}/layers`, token, { ...layerForm, users: layerForm.users ? layerForm.users.split(",").map((u: string) => u.trim()) : [] });
      show("Layer added", "success"); setRefresh(v => v + 1); setShowLayerForm(null); setLayerForm({});
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function rotate(layerId: number) {
    try { await apiFetch("POST", `/api/oncall/layers/${layerId}/rotate`, token, {}); show("Rotated", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>On-Call Schedules</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Schedule</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Schedule name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" placeholder="Timezone (e.g. UTC)" onChange={e => setForm(f => ({ ...f, timezone: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, escalation_policy_id: parseInt(e.target.value) || null }))}>
              <option value="">No escalation policy</option>
              {policies.data.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {schedules.data.map(s => (
        <div key={s.id} className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }} onClick={() => setExpanded(expanded === s.id ? null : s.id)}>
            <div>
              <span style={{ fontWeight: 700 }}>{s.name}</span>
              <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>{s.timezone}</span>
              {s.escalation_policy_name && <span className="pill medium" style={{ marginLeft: 8, fontSize: 11 }}>{s.escalation_policy_name}</span>}
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              {s.layers[0]?.current_user && <span style={{ fontSize: 13 }}><strong>On-call:</strong> {s.layers[0].current_user}</span>}
              {expanded === s.id ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            </div>
          </div>
          {expanded === s.id && (
            <div style={{ marginTop: 12 }}>
              {s.layers.map((l: any) => (
                <div key={l.id} style={{ padding: "10px 12px", background: "var(--surface)", borderRadius: 6, marginBottom: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <span style={{ fontWeight: 600 }}>{l.name}</span>
                      <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>{l.rotation_type}</span>
                      <span style={{ marginLeft: 8, fontSize: 12 }}>Rotation: {l.users.join(", ") || "No users"}</span>
                    </div>
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <span style={{ fontSize: 12 }}><strong>Now:</strong> <span style={{ color: "#22c55e" }}>{l.current_user ?? "—"}</span></span>
                      {isAdmin && <button className="ghost small" onClick={() => rotate(l.id)}>Rotate</button>}
                    </div>
                  </div>
                </div>
              ))}
              {isAdmin && (
                <div style={{ marginTop: 8 }}>
                  {showLayerForm === s.id ? (
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                      <input className="filter-select" style={{ width: 150 }} placeholder="Layer name" onChange={e => setLayerForm(f => ({ ...f, name: e.target.value }))} />
                      <select className="filter-select" style={{ width: 120 }} onChange={e => setLayerForm(f => ({ ...f, rotation_type: e.target.value }))}>
                        <option value="weekly">Weekly</option><option value="daily">Daily</option>
                      </select>
                      <input className="filter-select" style={{ flex: 1 }} placeholder="Users (comma-separated emails)" onChange={e => setLayerForm(f => ({ ...f, users: e.target.value }))} />
                      <button className="primary small" onClick={() => addLayer(s.id)}>Add</button>
                      <button className="ghost small" onClick={() => setShowLayerForm(null)}>✕</button>
                    </div>
                  ) : (
                    <div style={{ display: "flex", gap: 8 }}>
                      <button className="ghost small" onClick={() => setShowLayerForm(s.id)}><Plus size={13} />Add Layer</button>
                      <button className="ghost small" style={{ color: "#ef4444" }} onClick={() => del(s.id)}><Trash2 size={13} />Delete Schedule</button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      ))}
      {schedules.data.length === 0 && <p className="muted">No schedules.</p>}
    </div>
  );
}

export function OnCallPoliciesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const policies = useApi<EscalationPolicyT[]>("/api/oncall/policies", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ steps: [{ delay_minutes: 5, notify: [] }] });

  async function create() {
    try { await apiFetch("POST", "/api/oncall/policies", token, form); show("Policy created", "success"); setRefresh(v => v + 1); setShowForm(false); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete policy?")) return;
    try { await apiFetch("DELETE", `/api/oncall/policies/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Escalation Policies</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Policy</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Policy name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" type="number" placeholder="Repeat count (0=no repeat)" onChange={e => setForm(f => ({ ...f, repeat_count: parseInt(e.target.value) || 0 }))} />
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {policies.data.map(p => (
        <div key={p.id} className="card" style={{ marginBottom: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
            <span style={{ fontWeight: 700 }}>{p.name}</span>
            {p.repeat_count > 0 && <span className="muted" style={{ fontSize: 12 }}>Repeats {p.repeat_count}×</span>}
            {isAdmin && <button className="ghost small" onClick={() => del(p.id)}><Trash2 size={13} /></button>}
          </div>
          {p.steps.map((step: any, i: number) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, padding: "4px 0", borderTop: "1px solid var(--border)" }}>
              <span className="pill medium">Step {i + 1}</span>
              <span className="muted">Wait {step.delay_minutes ?? 0} min →</span>
              <span>Notify: {(step.notify || []).join(", ") || step.type || "on-call user"}</span>
            </div>
          ))}
          {p.steps.length === 0 && <p className="muted" style={{ fontSize: 12 }}>No steps defined.</p>}
        </div>
      ))}
      {policies.data.length === 0 && <p className="muted">No escalation policies.</p>}
    </div>
  );
}

export function OnCallPagesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const [statusFilter, setStatusFilter] = React.useState("fired");
  const pages = useApi<OncallPageT[]>(`/api/oncall/pages?status=${statusFilter}`, [], token, refresh);
  const schedules = useApi<OncallScheduleT[]>("/api/oncall/schedules", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ severity: "critical" });

  async function fire() {
    try { await apiFetch("POST", "/api/oncall/pages", token, form); show("Page fired", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({ severity: "critical" }); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function ack(id: number) {
    try { await apiFetch("POST", `/api/oncall/pages/${id}/acknowledge`, token, {}); show("Acknowledged", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function resolve(id: number) {
    try { await apiFetch("POST", `/api/oncall/pages/${id}/resolve`, token, {}); show("Resolved", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function escalate(id: number) {
    try { await apiFetch("POST", `/api/oncall/pages/${id}/escalate`, token, {}); show("Escalated to next level", "info"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const sevColor: Record<string, string> = { critical: "critical", high: "high", warning: "medium", info: "low" };

  return (
    <div>
      <div className="panel-header">
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>Pages</h3>
          <select className="filter-select" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
            <option value="triggered">Triggered</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option>
          </select>
        </div>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Fire Page</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
              <option value="critical">Critical</option><option value="high">High</option><option value="warning">Warning</option><option value="info">Info</option>
            </select>
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, schedule_id: parseInt(e.target.value) || null }))}>
              <option value="">No schedule (manual)</option>
              {schedules.data.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
            <input className="filter-select" style={{ gridColumn: "1 / -1" }} placeholder="Body (optional)" onChange={e => setForm(f => ({ ...f, body: e.target.value }))} />
          </div>
          <button className="primary small" onClick={fire}>Fire</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th>Title</th><th>Severity</th><th>Notified</th><th>Status</th><th>Escalation</th><th>Fired</th><th>Ack'd</th><th></th></tr></thead>
        <tbody>
          {pages.data.map(p => (
            <tr key={p.id}>
              <td style={{ fontWeight: 600 }}>{p.title}</td>
              <td><span className={`pill ${sevColor[p.severity] || "medium"}`}>{p.severity}</span></td>
              <td className="muted">{p.notified_user ?? "—"}</td>
              <td><span className={`pill ${p.status === "triggered" ? "critical" : p.status === "acknowledged" ? "high" : "low"}`}>{p.status}</span></td>
              <td className="muted" style={{ fontFamily: "monospace" }}>L{p.escalation_level ?? 0}</td>
              <td className="muted">{fmtDate(p.created_at)}</td>
              <td className="muted">{p.acknowledged_at ? fmtDate(p.acknowledged_at) : "—"}</td>
              <td style={{ display: "flex", gap: 4 }}>
                {p.status === "triggered" && <button className="ghost small" onClick={() => ack(p.id)}>Ack</button>}
                {(p.status === "triggered" || p.status === "acknowledged") && <button className="ghost small" onClick={() => escalate(p.id)}>Escalate</button>}
                {p.status !== "resolved" && <button className="ghost small" onClick={() => resolve(p.id)}>Resolve</button>}
              </td>
            </tr>
          ))}
          {pages.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No pages.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}
