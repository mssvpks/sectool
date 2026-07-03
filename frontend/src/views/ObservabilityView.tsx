import React from "react";
import { ScrollText, BarChart2, LayoutDashboard, GitBranch, Bug, Globe2, Database, Puzzle, RefreshCw, Plus, Trash2, X, SquarePen, CheckCircle2, ChevronRight } from "lucide-react";
import { BarChart, Bar, CartesianGrid, LineChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useApi, apiFetch, severityClass, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { LogStats, LogEntry, MetricSeries, MetricPoint, ObsAlertRule, DashboardSummary, DashboardDetail, Widget } from "../lib/types";

// ── Phase 4: Observability ────────────────────────────────────────────────────

export function ObservabilityView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"logs" | "metrics" | "dashboards" | "deployments" | "integrations" | "errors" | "rum" | "dbmon">("logs");
  const { toast, show, clear } = useToast();
  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div className="tab-bar">
        <button className={tab === "logs" ? "tab active" : "tab"} onClick={() => setTab("logs")}><ScrollText size={16} />Log Explorer</button>
        <button className={tab === "metrics" ? "tab active" : "tab"} onClick={() => setTab("metrics")}><BarChart2 size={16} />Metrics</button>
        <button className={tab === "dashboards" ? "tab active" : "tab"} onClick={() => setTab("dashboards")}><LayoutDashboard size={16} />Dashboards</button>
        <button className={tab === "deployments" ? "tab active" : "tab"} onClick={() => setTab("deployments")}><GitBranch size={16} />Deployments</button>
        <button className={tab === "errors" ? "tab active" : "tab"} onClick={() => setTab("errors")}><Bug size={16} />Error Tracking</button>
        <button className={tab === "rum" ? "tab active" : "tab"} onClick={() => setTab("rum")}><Globe2 size={16} />RUM</button>
        <button className={tab === "dbmon" ? "tab active" : "tab"} onClick={() => setTab("dbmon")}><Database size={16} />DB Monitoring</button>
        <button className={tab === "integrations" ? "tab active" : "tab"} onClick={() => setTab("integrations")}><Puzzle size={16} />Integrations</button>
      </div>
      {tab === "logs" && <LogExplorer token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "metrics" && <MetricsView token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "dashboards" && <DashboardsView token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "deployments" && <DeploymentsTab token={token} isAdmin={isAdmin} />}
      {tab === "errors" && <ErrorTrackingTab token={token} isAdmin={isAdmin} />}
      {tab === "rum" && <RumTab token={token} />}
      {tab === "dbmon" && <DbMonTab token={token} isAdmin={isAdmin} />}
      {tab === "integrations" && <IntegrationsTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

// ── Log explorer ──────────────────────────────────────────────────────────────

export const LOG_LEVEL_COLORS: Record<string, string> = {
  DEBUG: "#64748b", INFO: "#2563eb", WARN: "#d97706", WARNING: "#d97706", ERROR: "#dc2626", CRITICAL: "#7c2d12",
};

export function LevelBadge({ level }: { level: string }) {
  const color = LOG_LEVEL_COLORS[level] ?? "#64748b";
  return <span className="log-level-badge" style={{ background: color + "22", color, border: `1px solid ${color}44` }}>{level}</span>;
}

export function LogExplorer({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [q, setQ] = React.useState("");
  const [level, setLevel] = React.useState("");
  const [source, setSource] = React.useState("");
  const [hours, setHours] = React.useState(24);
  const [refresh, setRefresh] = React.useState(0);
  const [expanded, setExpanded] = React.useState<number | null>(null);

  const params = new URLSearchParams({ hours: String(hours), limit: "200" });
  if (level) params.set("level", level);
  if (source) params.set("source", source);
  if (q) params.set("q", q);

  const statsApi = useApi<LogStats>(`/api/obs/logs/stats?hours=${hours}`, { total: 0, by_level: {}, hours }, token, refresh);
  const logsApi = useApi<LogEntry[]>(`/api/obs/logs?${params}`, [], token, refresh);
  const sourcesApi = useApi<string[]>("/api/obs/logs/sources", [], token, refresh);

  const statColors: Record<string, string> = { ERROR: "#dc2626", CRITICAL: "#7c2d12", WARN: "#d97706", WARNING: "#d97706", INFO: "#2563eb", DEBUG: "#64748b" };

  return (
    <div>
      {/* Stats row */}
      <div className="obs-stats-row">
        <div className="obs-stat-card"><span className="obs-stat-value">{statsApi.data.total}</span><small>Total ({hours}h)</small></div>
        {Object.entries(statsApi.data.by_level).map(([lv, cnt]) => (
          <div key={lv} className="obs-stat-card" style={{ borderColor: (statColors[lv] ?? "#e4e8ee") + "66" }}>
            <span className="obs-stat-value" style={{ color: statColors[lv] ?? "#1f2937" }}>{cnt}</span>
            <small>{lv}</small>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="vuln-toolbar" style={{ marginBottom: 14 }}>
        <input className="filter-select" style={{ flex: 1, minWidth: 180 }} placeholder="Search message or source…" value={q} onChange={e => setQ(e.target.value)} />
        <select className="filter-select" value={level} onChange={e => setLevel(e.target.value)}>
          <option value="">All levels</option>
          {["DEBUG","INFO","WARN","ERROR","CRITICAL"].map(l => <option key={l} value={l}>{l}</option>)}
        </select>
        <select className="filter-select" value={source} onChange={e => setSource(e.target.value)}>
          <option value="">All sources</option>
          {sourcesApi.data.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="filter-select" value={hours} onChange={e => setHours(Number(e.target.value))}>
          {[1,6,24,48,168].map(h => <option key={h} value={h}>Last {h}h</option>)}
        </select>
        <button className="icon-btn" onClick={() => setRefresh(v => v + 1)} title="Refresh"><RefreshCw size={15} /></button>
      </div>

      {/* Log table */}
      <div className="panel">
        <div className="panel-title"><h2>Log Stream</h2><span>{logsApi.data.length} entries</span></div>
        <div className="obs-log-table">
          <div className="obs-log-head"><span>Time</span><span>Level</span><span>Source</span><span>Message</span></div>
          {logsApi.data.map(entry => (
            <div key={entry.id}>
              <div
                className={`obs-log-row ${entry.level === "ERROR" || entry.level === "CRITICAL" ? "obs-log-error" : ""}`}
                onClick={() => setExpanded(expanded === entry.id ? null : entry.id)}
                style={{ cursor: Object.keys(entry.structured).length ? "pointer" : "default" }}
              >
                <span className="mono small">{fmtDate(entry.timestamp)}</span>
                <span><LevelBadge level={entry.level} /></span>
                <span className="muted small">{entry.source}</span>
                <span className="obs-log-message">{entry.message}</span>
              </div>
              {expanded === entry.id && Object.keys(entry.structured).length > 0 && (
                <div className="obs-log-structured">
                  <pre>{JSON.stringify(entry.structured, null, 2)}</pre>
                </div>
              )}
            </div>
          ))}
          {logsApi.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No log entries found. Agents ship logs via check-in or use the API.</p>}
        </div>
      </div>
    </div>
  );
}

// ── Metrics view ──────────────────────────────────────────────────────────────

export function MetricsView({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [selected, setSelected] = React.useState<MetricSeries | null>(null);
  const [showNewSeries, setShowNewSeries] = React.useState(false);
  const [newForm, setNewForm] = React.useState({ name: "", unit: "", description: "" });
  const [saving, setSaving] = React.useState(false);
  const [pointForm, setPointForm] = React.useState("");
  const [hours, setHours] = React.useState(24);
  const [showRules, setShowRules] = React.useState(false);

  const seriesApi = useApi<MetricSeries[]>("/api/obs/metrics", [], token, refresh);
  const pointsApi = useApi<MetricPoint[]>(selected ? `/api/obs/metrics/${selected.id}/points?hours=${hours}` : "", [], token, refresh);
  const rulesApi = useApi<ObsAlertRule[]>("/api/obs/alert-rules", [], token, refresh);

  async function createSeries(ev: React.FormEvent) {
    ev.preventDefault(); setSaving(true);
    try {
      await apiFetch("POST", "/api/obs/metrics", token, newForm);
      showToast("Metric series created");
      setShowNewSeries(false);
      setNewForm({ name: "", unit: "", description: "" });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  async function pushPoint() {
    if (!selected) return;
    const val = parseFloat(pointForm);
    if (isNaN(val)) { showToast("Enter a valid number", "error"); return; }
    try {
      await apiFetch("POST", `/api/obs/metrics/${selected.id}/points`, token, [{ value: val }]);
      showToast("Point pushed");
      setPointForm("");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function deleteSeries(id: number) {
    if (!confirm("Delete this metric series and all its data?")) return;
    try {
      await apiFetch("DELETE", `/api/obs/metrics/${id}`, token);
      if (selected?.id === id) setSelected(null);
      showToast("Series deleted");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function deleteRule(id: number) {
    try {
      await apiFetch("DELETE", `/api/obs/alert-rules/${id}`, token);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  const chartData = pointsApi.data.map(p => ({
    time: new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(p.timestamp)),
    value: p.value,
  }));

  return (
    <div className="grid two" style={{ gap: 16, alignItems: "start" }}>
      {/* Left — series list */}
      <div>
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-title">
            <h2>Metric Series</h2>
            {isAdmin && <button className="primary small" onClick={() => setShowNewSeries(s => !s)}><Plus size={15} />New Series</button>}
          </div>
          {showNewSeries && (
            <form onSubmit={createSeries} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 14, marginBottom: 10 }}>
              <div className="form-row">
                <label>Name<input required value={newForm.name} onChange={e => setNewForm(f => ({ ...f, name: e.target.value }))} placeholder="app.request_latency" /></label>
                <label>Unit<input value={newForm.unit} onChange={e => setNewForm(f => ({ ...f, unit: e.target.value }))} placeholder="ms / % / count" /></label>
              </div>
              <label>Description<input value={newForm.description} onChange={e => setNewForm(f => ({ ...f, description: e.target.value }))} placeholder="Optional description" /></label>
              <div className="form-actions">
                <button type="submit" className="primary small" disabled={saving}>{saving ? "Creating…" : "Create"}</button>
                <button type="button" className="ghost small" onClick={() => setShowNewSeries(false)}>Cancel</button>
              </div>
            </form>
          )}
          <div className="obs-series-list">
            {seriesApi.data.map(s => (
              <div key={s.id} className={`obs-series-row ${selected?.id === s.id ? "selected" : ""}`} onClick={() => setSelected(s)}>
                <div>
                  <strong>{s.name}</strong>
                  {s.unit && <span className="muted small"> ({s.unit})</span>}
                  {s.description && <p className="muted small">{s.description}</p>}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                  {s.latest != null && <span style={{ fontWeight: 700, fontSize: 16 }}>{s.latest.toFixed(2)}</span>}
                  {isAdmin && <button className="icon-btn danger" onClick={ev => { ev.stopPropagation(); deleteSeries(s.id); }}><Trash2 size={13} /></button>}
                </div>
              </div>
            ))}
            {seriesApi.data.length === 0 && <p className="muted" style={{ padding: 12 }}>No series yet. Create one to start tracking custom metrics.</p>}
          </div>
        </div>

        {/* Alert rules */}
        <div className="panel">
          <div className="panel-title">
            <h2>Alert Rules</h2>
            <button className="ghost small" onClick={() => setShowRules(s => !s)}>{showRules ? "Hide" : "Manage"}</button>
          </div>
          {showRules && <AlertRuleManager token={token} rules={rulesApi.data} series={seriesApi.data} showToast={showToast} onRefresh={() => setRefresh(v => v + 1)} />}
          {!showRules && (
            <div className="compact-list">
              {rulesApi.data.map(r => (
                <div key={r.id} style={{ display: "flex", alignItems: "center", gap: 8, justifyContent: "space-between" }}>
                  <p style={{ margin: 0 }}><strong>{r.name}</strong> — {r.series_name} {r.operator} {r.threshold} → <span className={severityClass(r.severity)}>{r.severity}</span></p>
                  <button className="icon-btn danger" onClick={() => deleteRule(r.id)}><Trash2 size={13} /></button>
                </div>
              ))}
              {rulesApi.data.length === 0 && <p className="muted">No alert rules. Click Manage to add one.</p>}
            </div>
          )}
        </div>
      </div>

      {/* Right — chart + push */}
      <div>
        {selected ? (
          <>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-title">
                <h2>{selected.name}</h2>
                <select className="filter-select" value={hours} onChange={e => setHours(Number(e.target.value))}>
                  {[1,6,24,48,168].map(h => <option key={h} value={h}>Last {h}h</option>)}
                </select>
                <button className="icon-btn" onClick={() => setRefresh(v => v + 1)} title="Refresh"><RefreshCw size={15} /></button>
              </div>
              {chartData.length > 0 ? (
                <ResponsiveContainer width="100%" height={240}>
                  <LineChart data={chartData}>
                    <CartesianGrid stroke="#0d2a40" vertical={false} />
                    <XAxis dataKey="time" tickLine={false} axisLine={false} tick={{ fontSize: 10, fill: "#4a7a9a", fontFamily: "Courier New" }} />
                    <YAxis tickLine={false} axisLine={false} width={50} tick={{ fontSize: 10, fill: "#4a7a9a", fontFamily: "Courier New" }} unit={selected.unit ? ` ${selected.unit}` : ""} />
                    <Tooltip contentStyle={{ background: "#0c1e30", border: "1px solid #1a4860", color: "#c0e0f0", fontSize: 11, fontFamily: "Courier New" }} />
                    <Line type="monotone" dataKey="value" stroke="#00c8e0" strokeWidth={1.5} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              ) : (
                <p className="muted" style={{ padding: "32px 0", textAlign: "center" }}>No data in the last {hours}h. Push a point to start charting.</p>
              )}
            </div>
            <div className="panel">
              <div className="panel-title"><h2>Push Data Point</h2></div>
              <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                <input
                  className="filter-select" style={{ flex: 1 }} type="number" step="any"
                  placeholder={`Value (${selected.unit || "number"})`}
                  value={pointForm} onChange={e => setPointForm(e.target.value)}
                  onKeyDown={e => e.key === "Enter" && pushPoint()}
                />
                <button className="primary" onClick={pushPoint}>Push</button>
              </div>
            </div>
          </>
        ) : (
          <div className="panel" style={{ textAlign: "center", padding: "64px 0", color: "#94a3b8" }}>
            <BarChart2 size={40} style={{ margin: "0 auto 12px" }} />
            <p>Select a series on the left to view its chart.</p>
          </div>
        )}
      </div>
    </div>
  );
}

export function AlertRuleManager({ token, rules, series, showToast, onRefresh }: {
  token: string; rules: ObsAlertRule[]; series: MetricSeries[];
  showToast: (m: string, t?: "success"|"error"|"info") => void; onRefresh: () => void;
}) {
  const [form, setForm] = React.useState({ series_id: "", name: "", operator: ">=", threshold: "", severity: "High" });
  const [saving, setSaving] = React.useState(false);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  async function save(ev: React.FormEvent) {
    ev.preventDefault(); setSaving(true);
    try {
      await apiFetch("POST", "/api/obs/alert-rules", token, { ...form, series_id: Number(form.series_id), threshold: parseFloat(form.threshold) });
      showToast("Alert rule created");
      setForm({ series_id: "", name: "", operator: ">=", threshold: "", severity: "High" });
      onRefresh();
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  return (
    <form onSubmit={save} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 14 }}>
      <div className="form-row">
        <label>Metric Series<select required value={form.series_id} onChange={set("series_id")}>
          <option value="">— Select —</option>
          {series.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select></label>
        <label>Rule Name<input required value={form.name} onChange={set("name")} placeholder="High CPU alert" /></label>
      </div>
      <div className="form-row">
        <label>Operator<select value={form.operator} onChange={set("operator")}>
          {[">=",">","<","<=","=="].map(op => <option key={op} value={op}>{op}</option>)}
        </select></label>
        <label>Threshold<input required type="number" step="any" value={form.threshold} onChange={set("threshold")} placeholder="90" /></label>
        <label>Severity<select value={form.severity} onChange={set("severity")}>
          {["Critical","High","Medium","Low"].map(s => <option key={s} value={s}>{s}</option>)}
        </select></label>
      </div>
      <div className="form-actions">
        <button type="submit" className="primary small" disabled={saving}>{saving ? "Saving…" : "Add Rule"}</button>
      </div>
    </form>
  );
}

// ── Dashboards view ───────────────────────────────────────────────────────────

export function DashboardsView({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [editMode, setEditMode] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const listApi = useApi<DashboardSummary[]>("/api/obs/dashboards", [], token, refresh);
  const detailApi = useApi<DashboardDetail | null>(selected ? `/api/obs/dashboards/${selected}` : "", null, token, refresh);

  async function createDashboard() {
    if (!newName.trim()) return;
    setCreating(true);
    try {
      const d = await apiFetch("POST", "/api/obs/dashboards", token, { name: newName }) as { id: number };
      showToast("Dashboard created");
      setNewName("");
      setRefresh(v => v + 1);
      setSelected(d.id);
      setEditMode(true);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setCreating(false); }
  }

  async function deleteDashboard(id: number) {
    if (!confirm("Delete this dashboard?")) return;
    try {
      await apiFetch("DELETE", `/api/obs/dashboards/${id}`, token);
      showToast("Dashboard deleted");
      if (selected === id) setSelected(null);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  if (selected && detailApi.data) {
    return (
      <DashboardCanvas
        dashboard={detailApi.data} token={token} isAdmin={isAdmin}
        editMode={editMode} onToggleEdit={() => setEditMode(e => !e)}
        onBack={() => { setSelected(null); setEditMode(false); }}
        onRefresh={() => setRefresh(v => v + 1)} showToast={showToast}
      />
    );
  }

  return (
    <div>
      {/* Create bar */}
      {isAdmin && (
        <div className="vuln-toolbar" style={{ marginBottom: 16 }}>
          <input className="filter-select" style={{ flex: 1 }} placeholder="New dashboard name…" value={newName} onChange={e => setNewName(e.target.value)} onKeyDown={e => e.key === "Enter" && createDashboard()} />
          <button className="primary" onClick={createDashboard} disabled={creating}><Plus size={15} />{creating ? "Creating…" : "Create Dashboard"}</button>
        </div>
      )}

      {/* Dashboard grid */}
      <div className="obs-dash-grid">
        {listApi.data.map(d => (
          <div key={d.id} className="obs-dash-card" onClick={() => setSelected(d.id)}>
            <div className="obs-dash-card-header">
              <LayoutDashboard size={20} />
              <h3>{d.name}</h3>
            </div>
            {d.description && <p className="muted small">{d.description}</p>}
            <div className="obs-dash-card-footer">
              <span className="muted small">{d.widget_count} widget{d.widget_count !== 1 ? "s" : ""}</span>
              <span className="muted small">by {d.created_by}</span>
              {isAdmin && (
                <button className="icon-btn danger" onClick={ev => { ev.stopPropagation(); deleteDashboard(d.id); }}><Trash2 size={13} /></button>
              )}
            </div>
          </div>
        ))}
        {listApi.data.length === 0 && (
          <div className="empty-state"><LayoutDashboard size={44} /><p>No dashboards yet. Create one above.</p></div>
        )}
      </div>
    </div>
  );
}

export const WIDGET_SOURCES_BAR = ["findings_by_severity", "alerts_by_severity", "assets_by_criticality"];
export const WIDGET_SOURCES_STAT = ["alerts_open", "assets_total", "findings_critical", "log_errors_1h", "metric_latest"];

export function DashboardCanvas({ dashboard, token, isAdmin, editMode, onToggleEdit, onBack, onRefresh, showToast }: {
  dashboard: DashboardDetail; token: string; isAdmin: boolean;
  editMode: boolean; onToggleEdit: () => void;
  onBack: () => void; onRefresh: () => void;
  showToast: (m: string, t?: "success"|"error"|"info") => void;
}) {
  const [showAddWidget, setShowAddWidget] = React.useState(false);
  const seriesApi = useApi<MetricSeries[]>("/api/obs/metrics", [], token, 0);

  const [wForm, setWForm] = React.useState({
    widget_type: "stat", title: "", width: 2,
    config_source: "alerts_open", config_hours: 24, config_series_id: "", config_limit: 10,
  });

  function buildConfig(): Record<string, unknown> {
    const { widget_type, config_source, config_hours, config_series_id, config_limit } = wForm;
    if (widget_type === "metric_chart") return { series_id: Number(config_series_id), hours: config_hours };
    if (widget_type === "stat") return config_source === "metric_latest"
      ? { source: config_source, series_id: Number(config_series_id) }
      : { source: config_source };
    if (widget_type === "log_stream") return { limit: config_limit };
    if (widget_type === "bar_chart") return { source: config_source };
    return {};
  }

  async function addWidget(ev: React.FormEvent) {
    ev.preventDefault();
    try {
      await apiFetch("POST", `/api/obs/dashboards/${dashboard.id}/widgets`, token, {
        widget_type: wForm.widget_type,
        title: wForm.title || wForm.widget_type.replace(/_/g, " "),
        width: wForm.width,
        config: buildConfig(),
      });
      showToast("Widget added");
      setShowAddWidget(false);
      onRefresh();
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function removeWidget(widgetId: number) {
    try {
      await apiFetch("DELETE", `/api/obs/dashboards/${dashboard.id}/widgets/${widgetId}`, token);
      onRefresh();
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  const setW = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setWForm(f => ({ ...f, [k]: k === "width" || k === "config_hours" || k === "config_limit" ? Number(e.target.value) : e.target.value }));

  return (
    <div>
      <div className="panel-title" style={{ marginBottom: 16 }}>
        <button className="ghost small" onClick={onBack}>← Dashboards</button>
        <h2>{dashboard.name}</h2>
        {isAdmin && (
          <button className="primary small" onClick={onToggleEdit}>
            <SquarePen size={14} />{editMode ? "Done Editing" : "Edit"}
          </button>
        )}
        <button className="icon-btn" onClick={onRefresh} title="Refresh"><RefreshCw size={14} /></button>
      </div>

      {editMode && isAdmin && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-title"><h2>Add Widget</h2><button className="ghost small" onClick={() => setShowAddWidget(s => !s)}>{showAddWidget ? "Cancel" : "Open"}</button></div>
          {showAddWidget && (
            <form onSubmit={addWidget} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 14 }}>
              <div className="form-row">
                <label>Widget Type<select value={wForm.widget_type} onChange={setW("widget_type")}>
                  {[["stat","Stat (single value)"],["metric_chart","Metric Chart"],["log_stream","Log Stream"],["bar_chart","Bar Chart"],["asset_health","Asset Health"]].map(([v,l]) => (
                    <option key={v} value={v}>{l}</option>
                  ))}
                </select></label>
                <label>Title<input value={wForm.title} onChange={setW("title")} placeholder="Auto from type" /></label>
                <label>Width (1–4 cols)<input type="number" min={1} max={4} value={wForm.width} onChange={setW("width")} /></label>
              </div>

              {wForm.widget_type === "metric_chart" && (
                <div className="form-row">
                  <label>Metric Series<select value={wForm.config_series_id} onChange={setW("config_series_id")}>
                    <option value="">— Select —</option>
                    {seriesApi.data.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                  </select></label>
                  <label>Time Range (hours)<input type="number" value={wForm.config_hours} onChange={setW("config_hours")} /></label>
                </div>
              )}

              {wForm.widget_type === "stat" && (
                <div className="form-row">
                  <label>Data Source<select value={wForm.config_source} onChange={setW("config_source")}>
                    {WIDGET_SOURCES_STAT.map(s => <option key={s} value={s}>{s}</option>)}
                  </select></label>
                  {wForm.config_source === "metric_latest" && (
                    <label>Metric Series<select value={wForm.config_series_id} onChange={setW("config_series_id")}>
                      <option value="">— Select —</option>
                      {seriesApi.data.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                    </select></label>
                  )}
                </div>
              )}

              {wForm.widget_type === "log_stream" && (
                <label>Max Log Lines<input type="number" value={wForm.config_limit} onChange={setW("config_limit")} /></label>
              )}

              {wForm.widget_type === "bar_chart" && (
                <label>Data Source<select value={wForm.config_source} onChange={setW("config_source")}>
                  {WIDGET_SOURCES_BAR.map(s => <option key={s} value={s}>{s}</option>)}
                </select></label>
              )}

              <div className="form-actions">
                <button type="submit" className="primary small">Add Widget</button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* Widget grid */}
      <div className="obs-widget-grid">
        {dashboard.widgets.map(w => (
          <div key={w.id} className={`obs-widget obs-widget-w${w.width}`}>
            <div className="obs-widget-header">
              <h3>{w.title}</h3>
              {editMode && isAdmin && (
                <button className="icon-btn danger" onClick={() => removeWidget(w.id)}><X size={13} /></button>
              )}
            </div>
            <WidgetRenderer widget={w} />
          </div>
        ))}
        {dashboard.widgets.length === 0 && (
          <div className="empty-state" style={{ gridColumn: "1 / -1" }}>
            <LayoutDashboard size={40} />
            <p>{editMode ? 'Click "Open" above to add your first widget.' : "This dashboard has no widgets yet."}</p>
          </div>
        )}
      </div>
    </div>
  );
}

export function WidgetRenderer({ widget }: { widget: Widget }) {
  const { widget_type, data } = widget;

  if (widget_type === "stat") {
    const d = data as { value: number | null };
    return (
      <div className="obs-widget-stat">
        <span>{d?.value != null ? d.value.toLocaleString() : "—"}</span>
      </div>
    );
  }

  if (widget_type === "metric_chart") {
    const pts = (data as { timestamp: string; value: number }[]) ?? [];
    const chartData = pts.map(p => ({
      time: new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(p.timestamp)),
      value: p.value,
    }));
    return (
      <ResponsiveContainer width="100%" height={180}>
        <LineChart data={chartData}>
          <CartesianGrid stroke="#0d2a40" vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} tick={{ fontSize: 9, fill: "#4a7a9a", fontFamily: "Courier New" }} />
          <YAxis tickLine={false} axisLine={false} width={40} tick={{ fontSize: 9, fill: "#4a7a9a", fontFamily: "Courier New" }} />
          <Tooltip contentStyle={{ background: "#0c1e30", border: "1px solid #1a4860", color: "#c0e0f0", fontSize: 10, fontFamily: "Courier New" }} />
          <Line type="monotone" dataKey="value" stroke="#00c8e0" strokeWidth={1.5} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    );
  }

  if (widget_type === "bar_chart") {
    const items = (data as { label: string; value: number }[]) ?? [];
    return (
      <ResponsiveContainer width="100%" height={180}>
        <BarChart data={items} layout="vertical">
          <CartesianGrid stroke="#0d2a40" horizontal={false} />
          <XAxis type="number" tickLine={false} axisLine={false} tick={{ fontSize: 9, fill: "#4a7a9a", fontFamily: "Courier New" }} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={90} tick={{ fontSize: 9, fill: "#4a7a9a", fontFamily: "Courier New" }} />
          <Tooltip contentStyle={{ background: "#0c1e30", border: "1px solid #1a4860", color: "#c0e0f0", fontSize: 10, fontFamily: "Courier New" }} />
          <Bar dataKey="value" fill="#00c8e0" radius={0} />
        </BarChart>
      </ResponsiveContainer>
    );
  }

  if (widget_type === "log_stream") {
    const entries = (data as { timestamp: string; level: string; message: string; source: string }[]) ?? [];
    return (
      <div className="obs-widget-logs">
        {entries.map((e, i) => (
          <div key={i} className="obs-widget-log-row">
            <LevelBadge level={e.level} />
            <span className="muted small">{e.source}</span>
            <span className="obs-log-message">{e.message}</span>
          </div>
        ))}
        {entries.length === 0 && <p className="muted small">No entries.</p>}
      </div>
    );
  }

  if (widget_type === "asset_health") {
    const d = data as { total: number; online: number; offline: number };
    return (
      <div className="obs-widget-health">
        <div><span style={{ color: "#16a34a", fontSize: 24, fontWeight: 800 }}>{d?.online ?? 0}</span><small>Online</small></div>
        <div><span style={{ color: "#dc2626", fontSize: 24, fontWeight: 800 }}>{d?.offline ?? 0}</span><small>Offline</small></div>
        <div><span style={{ color: "#64748b", fontSize: 24, fontWeight: 800 }}>{d?.total ?? 0}</span><small>Total</small></div>
      </div>
    );
  }

  return <p className="muted small">Unknown widget type: {widget_type}</p>;
}

// ── Datadog 100%: Deployments Tab ─────────────────────────────────────────────

type DeploymentT = { id: number; service_name: string; version: string; environment: string; deployed_by: string | null; commit_sha: string | null; description: string | null; deploy_time: string };

export function DeploymentsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const deploys = useApi<DeploymentT[]>("/api/obs/deployments", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function create() {
    try { await apiFetch("POST", "/api/obs/deployments", token, form); show("Deployment marked", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Remove deployment marker?")) return;
    try { await apiFetch("DELETE", `/api/obs/deployments/${id}`, token); show("Removed", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const envColor: Record<string, string> = { production: "critical", staging: "high", development: "low", qa: "medium" };

  return (
    <div>
      <div className="panel-header">
        <h3>Deployment Markers</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Mark Deployment</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Service name" onChange={e => setForm(f => ({ ...f, service_name: e.target.value }))} />
            <input className="filter-select" placeholder="Version (e.g. 1.4.2)" onChange={e => setForm(f => ({ ...f, version: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, environment: e.target.value }))}>
              <option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option><option value="qa">QA</option>
            </select>
            <input className="filter-select" placeholder="Commit SHA (optional)" onChange={e => setForm(f => ({ ...f, commit_sha: e.target.value }))} />
            <input className="filter-select" placeholder="Deployed by (email)" onChange={e => setForm(f => ({ ...f, deployed_by: e.target.value }))} />
            <input className="filter-select" placeholder="Description" onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Save</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th>Service</th><th>Version</th><th>Environment</th><th>Deployed By</th><th>Commit</th><th>Time</th>{isAdmin && <th></th>}</tr></thead>
        <tbody>
          {deploys.data.map(d => (
            <tr key={d.id}>
              <td style={{ fontWeight: 600 }}>{d.service_name}</td>
              <td><span className="pill low">{d.version}</span></td>
              <td><span className={`pill ${envColor[d.environment] || "medium"}`}>{d.environment}</span></td>
              <td className="muted">{d.deployed_by ?? "—"}</td>
              <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{d.commit_sha ? d.commit_sha.slice(0, 8) : "—"}</td>
              <td className="muted">{fmtDate(d.deploy_time)}</td>
              {isAdmin && <td><button className="ghost small" onClick={() => del(d.id)}><Trash2 size={13} /></button></td>}
            </tr>
          ))}
          {deploys.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No deployments yet.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── Datadog 100%: Error Tracking Tab ─────────────────────────────────────────

type ErrorGroupT = { id: number; fingerprint: string; title: string; culprit: string | null; platform: string; service_name: string | null; environment: string; status: string; times_seen: number; first_seen: string; last_seen: string; assigned_to: string | null };

export function ErrorTrackingTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const [statusFilter, setStatusFilter] = React.useState("unresolved");
  const groups = useApi<ErrorGroupT[]>(`/api/errors/groups?status=${statusFilter}`, [], token, refresh);
  const stats = useApi<any>("/api/errors/stats", null, token, refresh);
  const [selected, setSelected] = React.useState<ErrorGroupT | null>(null);
  const detail = useApi<any>(selected ? `/api/errors/groups/${selected.id}` : "", null, token);

  async function updateStatus(id: number, status: string) {
    try { await apiFetch("PATCH", `/api/errors/groups/${id}`, token, { status }); show("Updated", "success"); setRefresh(v => v + 1); setSelected(null); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const s = stats.data;

  if (selected) {
    const d = detail.data;
    return (
      <div>
        <button className="ghost small" onClick={() => setSelected(null)} style={{ marginBottom: 12 }}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} />Back</button>
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 12 }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 4 }}>{selected.title}</div>
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{selected.culprit}</div>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="primary small" onClick={() => updateStatus(selected.id, "resolved")}>Resolve</button>
              <button className="ghost small" onClick={() => updateStatus(selected.id, "ignored")}>Ignore</button>
            </div>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
            <div className="metric-card"><div className="metric-value">{selected.times_seen.toLocaleString()}</div><div className="metric-label">Times Seen</div></div>
            <div className="metric-card"><div className="metric-value">{selected.service_name ?? "—"}</div><div className="metric-label">Service</div></div>
            <div className="metric-card"><div className="metric-value">{selected.environment}</div><div className="metric-label">Environment</div></div>
            <div className="metric-card"><div className="metric-value">{fmtDate(selected.first_seen)}</div><div className="metric-label">First Seen</div></div>
          </div>
          {d && d.recent_events && (
            <div>
              <h4 style={{ marginBottom: 8 }}>Recent Events</h4>
              {d.recent_events.map((ev: any) => (
                <div key={ev.id} style={{ padding: "8px 12px", background: "var(--surface)", borderRadius: 6, marginBottom: 6, fontSize: 13 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                    <span style={{ fontWeight: 600 }}>{ev.exception_type}</span>
                    <span className="muted">{fmtDate(ev.timestamp)}</span>
                  </div>
                  {ev.stack_trace && (
                    <pre style={{ fontSize: 11, background: "var(--bg)", padding: 8, borderRadius: 4, overflow: "auto", maxHeight: 120, margin: 0 }}>{ev.stack_trace.slice(0, 600)}</pre>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div>
      {s && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
          <div className="metric-card"><div className="metric-value" style={{ color: s.unresolved > 0 ? "#ef4444" : undefined }}>{s.unresolved}</div><div className="metric-label">Unresolved Issues</div></div>
          <div className="metric-card"><div className="metric-value">{s.total_groups}</div><div className="metric-label">Total Groups</div></div>
          <div className="metric-card"><div className="metric-value">{s.recent_events}</div><div className="metric-label">Events (24h)</div></div>
          <div className="metric-card"><div className="metric-value">{Object.keys(s.by_service || {}).length}</div><div className="metric-label">Affected Services</div></div>
        </div>
      )}
      <div className="panel-header">
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>Error Groups</h3>
          <select className="filter-select" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
            <option value="unresolved">Unresolved</option><option value="resolved">Resolved</option><option value="ignored">Ignored</option>
          </select>
        </div>
      </div>
      <table className="data-table">
        <thead><tr><th>Issue</th><th>Service</th><th>Env</th><th>Times Seen</th><th>Last Seen</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {groups.data.map(g => (
            <tr key={g.id} style={{ cursor: "pointer" }} onClick={() => setSelected(g)}>
              <td>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{g.title.slice(0, 80)}</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{g.culprit}</div>
              </td>
              <td className="muted">{g.service_name ?? "—"}</td>
              <td><span className="pill medium">{g.environment}</span></td>
              <td style={{ fontWeight: 600 }}>{g.times_seen.toLocaleString()}</td>
              <td className="muted">{fmtDate(g.last_seen)}</td>
              <td><span className={`pill ${g.status === "unresolved" ? "critical" : g.status === "resolved" ? "low" : "medium"}`}>{g.status}</span></td>
              <td onClick={e => e.stopPropagation()}>
                <button className="ghost small" onClick={() => updateStatus(g.id, g.status === "resolved" ? "unresolved" : "resolved")}>
                  {g.status === "resolved" ? "Unresolve" : "Resolve"}
                </button>
              </td>
            </tr>
          ))}
          {groups.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No issues.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── Datadog 100%: RUM Tab ─────────────────────────────────────────────────────

type RumSessionT = { id: number; session_id: string; application_id: string; page_url: string | null; device_type: string; country: string | null; page_views: number; actions: number; errors: number; lcp_ms: number | null; fid_ms: number | null; cls_score: number | null; start_time: string; duration_ms: number | null };

export function RumTab({ token }: { token: string }) {
  const sessions = useApi<RumSessionT[]>("/api/obs/rum/sessions", [], token);
  const vitals = useApi<any>("/api/obs/rum/vitals", null, token);
  const v = vitals.data;

  const vitalColor = (val: number | null, good: number, meh: number) => {
    if (val === null) return "var(--text-muted)";
    return val <= good ? "#22c55e" : val <= meh ? "#f59e0b" : "#ef4444";
  };

  return (
    <div>
      {v && (
        <div style={{ marginBottom: 20 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(6, 1fr)", gap: 12, marginBottom: 12 }}>
            <div className="metric-card"><div className="metric-value">{v.sessions}</div><div className="metric-label">Sessions</div></div>
            <div className="metric-card"><div className="metric-value" style={{ color: v.total_errors > 0 ? "#ef4444" : undefined }}>{v.total_errors}</div><div className="metric-label">JS Errors</div></div>
            <div className="metric-card">
              <div className="metric-value" style={{ color: vitalColor(v.lcp_p75_ms, 2500, 4000) }}>{v.lcp_p75_ms !== null ? `${v.lcp_p75_ms}ms` : "—"}</div>
              <div className="metric-label">LCP p75</div>
            </div>
            <div className="metric-card">
              <div className="metric-value" style={{ color: vitalColor(v.fid_p75_ms, 100, 300) }}>{v.fid_p75_ms !== null ? `${v.fid_p75_ms}ms` : "—"}</div>
              <div className="metric-label">FID p75</div>
            </div>
            <div className="metric-card">
              <div className="metric-value" style={{ color: vitalColor(v.cls_p75, 0.1, 0.25) }}>{v.cls_p75 !== null ? v.cls_p75 : "—"}</div>
              <div className="metric-label">CLS p75</div>
            </div>
            <div className="metric-card">
              <div className="metric-value" style={{ color: "#22c55e" }}>{v.lcp_good_pct !== null ? `${v.lcp_good_pct}%` : "—"}</div>
              <div className="metric-label">Good LCP</div>
            </div>
          </div>
          <div style={{ padding: "10px 14px", background: "var(--surface)", borderRadius: 8, fontSize: 12, color: "var(--text-muted)" }}>
            <strong>SDK Integration:</strong> Add <code style={{ fontSize: 11 }}>X-SecTool-App-Id: YOUR_APP_ID</code> header and POST events to <code style={{ fontSize: 11 }}>POST /api/obs/rum/ingest</code>
          </div>
        </div>
      )}
      <h3 style={{ marginBottom: 12 }}>Sessions (24h)</h3>
      <table className="data-table">
        <thead><tr><th>Session ID</th><th>App</th><th>Device</th><th>Country</th><th>Page Views</th><th>Actions</th><th>Errors</th><th>LCP</th><th>Started</th></tr></thead>
        <tbody>
          {sessions.data.map(s => (
            <tr key={s.id}>
              <td style={{ fontFamily: "monospace", fontSize: 11 }}>{s.session_id.slice(0, 12)}…</td>
              <td className="muted">{s.application_id}</td>
              <td><span className="pill medium">{s.device_type}</span></td>
              <td className="muted">{s.country ?? "—"}</td>
              <td>{s.page_views}</td>
              <td>{s.actions}</td>
              <td style={{ color: s.errors > 0 ? "#ef4444" : undefined }}>{s.errors}</td>
              <td style={{ color: s.lcp_ms !== null ? vitalColor(s.lcp_ms, 2500, 4000) : undefined }}>{s.lcp_ms !== null ? `${s.lcp_ms}ms` : "—"}</td>
              <td className="muted">{fmtDate(s.start_time)}</td>
            </tr>
          ))}
          {sessions.data.length === 0 && <tr><td colSpan={9} className="muted" style={{ textAlign: "center" }}>No sessions yet. Integrate the RUM SDK to start collecting data.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── Datadog 100%: Database Monitoring Tab ─────────────────────────────────────

type DbMonConfig = { id: number; name: string; db_type: string; host: string; port: number; database_name: string | null; enabled: boolean; created_at: string };
type DbQuery = { id: number; config_id: number; query_normalized: string; calls: number; mean_time_ms: number; max_time_ms: number; is_slow: boolean; rows_returned: number; collected_at: string };

export function DbMonTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const [selectedConfig, setSelectedConfig] = React.useState<number | null>(null);
  const configs = useApi<DbMonConfig[]>("/api/dbmon/configs", [], token, refresh);
  const stats = useApi<any>(selectedConfig ? `/api/dbmon/stats?config_id=${selectedConfig}` : "/api/dbmon/stats", null, token, refresh);
  const queries = useApi<DbQuery[]>(selectedConfig ? `/api/dbmon/queries?config_id=${selectedConfig}&slow_only=false&limit=50` : "/api/dbmon/queries?limit=50", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ db_type: "postgresql", port: 5432 });

  async function create() {
    try { await apiFetch("POST", "/api/dbmon/configs", token, form); show("Config created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({ db_type: "postgresql", port: 5432 }); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const s = stats.data;

  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "280px 1fr", gap: 16 }}>
        <div>
          <div className="panel-header" style={{ marginBottom: 8 }}>
            <h4 style={{ margin: 0 }}>Databases</h4>
            {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={13} /></button>}
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 10, padding: 12 }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <input className="filter-select" placeholder="Name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, db_type: e.target.value }))}>
                  {["postgresql","mysql","mssql","mongodb","redis","oracle"].map(t => <option key={t} value={t}>{t}</option>)}
                </select>
                <input className="filter-select" placeholder="Host" onChange={e => setForm(f => ({ ...f, host: e.target.value }))} />
                <input className="filter-select" type="number" defaultValue={5432} placeholder="Port" onChange={e => setForm(f => ({ ...f, port: parseInt(e.target.value) }))} />
                <input className="filter-select" placeholder="Database name" onChange={e => setForm(f => ({ ...f, database_name: e.target.value }))} />
              </div>
              <div style={{ marginTop: 8, display: "flex", gap: 6 }}>
                <button className="primary small" onClick={create}>Add</button>
                <button className="ghost small" onClick={() => setShowForm(false)}>✕</button>
              </div>
            </div>
          )}
          {(configs.data as DbMonConfig[]).map(c => (
            <div key={c.id} className="card" style={{ marginBottom: 8, padding: "10px 12px", cursor: "pointer", border: selectedConfig === c.id ? "1px solid var(--accent)" : "1px solid var(--border)" }} onClick={() => setSelectedConfig(c.id)}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{c.name}</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{c.db_type}@{c.host}:{c.port}</div>
              <div style={{ marginTop: 4 }}><span className={`pill ${c.enabled ? "low" : "medium"}`}>{c.enabled ? "active" : "disabled"}</span></div>
            </div>
          ))}
          {configs.data.length === 0 && <p className="muted" style={{ fontSize: 13 }}>No databases configured.</p>}
        </div>
        <div>
          {s && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
              <div className="metric-card"><div className="metric-value">{s.total_queries}</div><div className="metric-label">Query Samples</div></div>
              <div className="metric-card"><div className="metric-value" style={{ color: s.slow_queries > 0 ? "#f59e0b" : undefined }}>{s.slow_queries}</div><div className="metric-label">Slow Queries</div></div>
              <div className="metric-card"><div className="metric-value">{s.avg_mean_ms}ms</div><div className="metric-label">Avg Latency</div></div>
              <div className="metric-card"><div className="metric-value">{s.p99_ms}ms</div><div className="metric-label">P99 Latency</div></div>
            </div>
          )}
          <h4 style={{ marginBottom: 10 }}>Top Queries by Latency</h4>
          <table className="data-table">
            <thead><tr><th>Query</th><th>Calls</th><th>Mean (ms)</th><th>Max (ms)</th><th>Rows</th><th>Slow</th></tr></thead>
            <tbody>
              {queries.data.map(q => (
                <tr key={q.id}>
                  <td style={{ fontFamily: "monospace", fontSize: 11, maxWidth: 400, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={q.query_normalized}>{q.query_normalized.slice(0, 80)}</td>
                  <td>{q.calls}</td>
                  <td style={{ color: q.mean_time_ms > 100 ? "#f59e0b" : undefined }}>{q.mean_time_ms.toFixed(1)}</td>
                  <td style={{ color: q.max_time_ms > 500 ? "#ef4444" : undefined }}>{q.max_time_ms.toFixed(1)}</td>
                  <td className="muted">{q.rows_returned}</td>
                  <td>{q.is_slow ? <span className="pill high">slow</span> : <span className="pill low">ok</span>}</td>
                </tr>
              ))}
              {queries.data.length === 0 && <tr><td colSpan={6} className="muted" style={{ textAlign: "center" }}>No query data yet. Deploy a DB agent to start collecting.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ── Datadog 100%: Integrations Tab ────────────────────────────────────────────

type IntegrationT = { id: number; name: string; integration_type: string; description: string | null; status: string; last_sync_at: string | null; metrics_collected: number; created_at: string };

export function IntegrationsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const integrations = useApi<IntegrationT[]>("/api/integrations", [], token, refresh);
  const catalog = useApi<any[]>("/api/integrations/catalog", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ integration_type: "prometheus" });
  const [selectedType, setSelectedType] = React.useState("prometheus");

  async function create() {
    try { await apiFetch("POST", "/api/integrations", token, form); show("Integration added", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({ integration_type: selectedType }); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function test(id: number) {
    try { await apiFetch("POST", `/api/integrations/${id}/test`, token, {}); show("Test queued — status will update shortly", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function sync(id: number) {
    try {
      const r = await apiFetch("POST", `/api/integrations/${id}/sync`, token, {}) as { synced?: number; message?: string };
      show(r.synced !== undefined ? `Synced ${r.synced} records` : (r.message ?? "Sync complete"), "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Remove integration?")) return;
    try { await apiFetch("DELETE", `/api/integrations/${id}`, token); show("Removed", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const statusColor: Record<string, string> = { healthy: "low", configured: "medium", testing: "medium", error: "critical", disabled: "high" };
  const configuredTypes = new Set(integrations.data.map(i => i.integration_type));

  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
        <div className="metric-card"><div className="metric-value">{integrations.data.length}</div><div className="metric-label">Configured</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: "#22c55e" }}>{integrations.data.filter(i => i.status === "healthy").length}</div><div className="metric-label">Healthy</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: "#ef4444" }}>{integrations.data.filter(i => i.status === "error").length}</div><div className="metric-label">Errors</div></div>
        <div className="metric-card"><div className="metric-value">{catalog.data.length}</div><div className="metric-label">Available</div></div>
      </div>

      <div className="panel-header" style={{ marginBottom: 16 }}>
        <h3 style={{ margin: 0 }}>Active Integrations</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Add Integration</button>}
      </div>

      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <select className="filter-select" value={selectedType} onChange={e => { setSelectedType(e.target.value); setForm(f => ({ ...f, integration_type: e.target.value })); }}>
              {catalog.data.map((c: any) => <option key={c.type} value={c.type}>{c.display}</option>)}
            </select>
            <input className="filter-select" placeholder="Display name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Add</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}

      <table className="data-table">
        <thead><tr><th>Name</th><th>Type</th><th>Status</th><th>Last Sync</th><th>Metrics</th>{isAdmin && <th></th>}</tr></thead>
        <tbody>
          {integrations.data.map(i => (
            <tr key={i.id}>
              <td style={{ fontWeight: 600 }}>{i.name}</td>
              <td><span className="pill medium">{i.integration_type}</span></td>
              <td><span className={`pill ${statusColor[i.status] || "medium"}`}>{i.status}</span></td>
              <td className="muted">{i.last_sync_at ? fmtDate(i.last_sync_at) : "Never"}</td>
              <td>{i.metrics_collected.toLocaleString()}</td>
              {isAdmin && (
                <td style={{ display: "flex", gap: 4 }}>
                  <button className="ghost small" onClick={() => test(i.id)}>Test</button>
                  {(i.integration_type === "jira" || i.integration_type === "servicenow") && (
                    <button className="ghost small" onClick={() => sync(i.id)}>Sync</button>
                  )}
                  <button className="ghost small" onClick={() => del(i.id)}><Trash2 size={13} /></button>
                </td>
              )}
            </tr>
          ))}
          {integrations.data.length === 0 && <tr><td colSpan={6} className="muted" style={{ textAlign: "center" }}>No integrations configured.</td></tr>}
        </tbody>
      </table>

      <h3 style={{ marginTop: 24, marginBottom: 12 }}>Integration Catalog</h3>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
        {catalog.data.map((c: any) => (
          <div key={c.type} className="card" style={{ padding: "12px 14px", opacity: configuredTypes.has(c.type) ? 1 : 0.7 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <span style={{ fontWeight: 600, fontSize: 13 }}>{c.display}</span>
              {configuredTypes.has(c.type) && <CheckCircle2 size={14} style={{ color: "#22c55e" }} />}
            </div>
            <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>{c.description}</div>
            <span className="pill medium" style={{ fontSize: 10 }}>{c.category}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
