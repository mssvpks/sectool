import React from "react";
import { Share2, GitBranch, Network, Workflow, XCircle, AlertTriangle, Gauge, RefreshCw, X, Plus, Trash2, TestTube2 } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { MetricCard, useToast } from "../lib/components";
import type { ApmService, ApmTrace, LogPipeline, ServiceMap } from "../lib/types";

// ── Phase 8: APM View ─────────────────────────────────────────────────────────

export function ApmView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"services" | "traces" | "map" | "pipelines">("services");
  const { show } = useToast();
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "services" ? "active" : ""} onClick={() => setTab("services")}><Share2 size={15} />Services</button>
        <button className={tab === "traces" ? "active" : ""} onClick={() => setTab("traces")}><GitBranch size={15} />Traces</button>
        <button className={tab === "map" ? "active" : ""} onClick={() => setTab("map")}><Network size={15} />Service Map</button>
        <button className={tab === "pipelines" ? "active" : ""} onClick={() => setTab("pipelines")}><Workflow size={15} />Log Pipelines</button>
      </div>
      {tab === "services" && <ApmServicesTab token={token} />}
      {tab === "traces" && <ApmTracesTab token={token} />}
      {tab === "map" && <ApmServiceMapTab token={token} />}
      {tab === "pipelines" && <LogPipelinesTab token={token} isAdmin={isAdmin} showToast={show} />}
    </div>
  );
}

export function ApmServicesTab({ token }: { token: string }) {
  const [refresh] = React.useState(0);
  const services = useApi<ApmService[]>("/api/apm/services", [], token, refresh);
  const stats = useApi<{ total_traces: number; error_count: number; error_rate_pct: number; avg_latency_ms?: number; p95_latency_ms?: number }>("/api/apm/stats?hours=1", { total_traces: 0, error_count: 0, error_rate_pct: 0 }, token, refresh);

  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 20 }}>
        <MetricCard label="Services" value={services.data.length} icon={<Share2 size={16} />} tone="low" />
        <MetricCard label="Traces (1h)" value={stats.data.total_traces} icon={<GitBranch size={16} />} tone="low" />
        <MetricCard label="Errors (1h)" value={stats.data.error_count} icon={<XCircle size={16} />} tone="critical" />
        <MetricCard label="Error Rate" value={`${stats.data.error_rate_pct}%`} icon={<AlertTriangle size={16} />} tone={stats.data.error_rate_pct > 5 ? "high" : "low"} />
        <MetricCard label="Avg Latency" value={stats.data.avg_latency_ms ? `${stats.data.avg_latency_ms}ms` : "—"} icon={<Gauge size={16} />} tone="medium" />
      </div>
      {services.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Service</th><th>Language</th><th>Env</th><th>Traces (1h)</th><th>Errors</th><th>Error Rate</th><th>Avg Latency</th><th>Last Seen</th></tr></thead>
          <tbody>
            {services.data.map(svc => (
              <tr key={svc.id}>
                <td style={{ fontWeight: 600 }}>{svc.name}</td>
                <td className="muted">{svc.language ?? "—"}</td>
                <td><span className="pill medium">{svc.environment ?? "—"}</span></td>
                <td>{svc.traces_1h}</td>
                <td style={{ color: svc.errors_1h > 0 ? "var(--severity-high)" : undefined }}>{svc.errors_1h}</td>
                <td><span className={`pill ${svc.error_rate > 5 ? "high" : svc.error_rate > 1 ? "medium" : "low"}`}>{svc.error_rate}%</span></td>
                <td className="muted">{svc.avg_latency_ms ? `${svc.avg_latency_ms}ms` : "—"}</td>
                <td className="muted">{fmtDate(svc.last_seen)}</td>
              </tr>
            ))}
            {services.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No services registered. Instrument your services with the APM agent.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function ApmTracesTab({ token }: { token: string }) {
  const [errorOnly, setErrorOnly] = React.useState(false);
  const [refresh, setRefresh] = React.useState(0);
  const traces = useApi<ApmTrace[]>(`/api/apm/traces?limit=100${errorOnly ? "&error_only=true" : ""}`, [], token, refresh);
  const [selected, setSelected] = React.useState<ApmTrace | null>(null);

  return (
    <div>
      <div className="panel-header">
        <h3>Traces</h3>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13, cursor: "pointer" }}>
          <input type="checkbox" checked={errorOnly} onChange={e => { setErrorOnly(e.target.checked); setRefresh(v => v + 1); }} />Errors only
        </label>
        <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
      </div>
      {selected && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <strong>{selected.root_operation}</strong>
            <button className="ghost small" onClick={() => setSelected(null)}><X size={13} /></button>
          </div>
          <div style={{ display: "flex", gap: 16, fontSize: 12, margin: "6px 0" }}>
            <span>Trace ID: <code>{selected.trace_id}</code></span>
            <span>Method: {selected.http_method}</span>
            <span>Status: {selected.http_status}</span>
            <span>Duration: {selected.duration_ms}ms</span>
            <span>Spans: {selected.span_count}</span>
          </div>
          {selected.error && <span className="pill critical">ERROR: {selected.error_message}</span>}
        </div>
      )}
      {traces.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Operation</th><th>Method</th><th>Status</th><th>Duration</th><th>Spans</th><th>Error</th><th>Time</th></tr></thead>
          <tbody>
            {traces.data.map(t => (
              <tr key={t.id} onClick={() => setSelected(t)} style={{ cursor: "pointer" }}>
                <td style={{ fontWeight: 600 }}>{t.root_operation}</td>
                <td className="muted">{t.http_method ?? "—"}</td>
                <td>{t.http_status ? <span className={`pill ${t.http_status >= 500 ? "critical" : t.http_status >= 400 ? "high" : "low"}`}>{t.http_status}</span> : "—"}</td>
                <td style={{ color: t.duration_ms > 1000 ? "var(--severity-high)" : undefined }}>{t.duration_ms}ms</td>
                <td className="muted">{t.span_count}</td>
                <td>{t.error ? <span className="pill critical">Error</span> : <span className="pill low">OK</span>}</td>
                <td className="muted">{fmtDate(t.started_at)}</td>
              </tr>
            ))}
            {traces.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No traces. Send traces via POST /api/apm/ingest</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function LogPipelinesTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const pipes = useApi<LogPipeline[]>("/api/apm/pipelines", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", description: "", source_filter: "", enabled: true, rules: [{ type: "regex", pattern: "", target_field: "extracted" }] });
  const [saving, setSaving] = React.useState(false);
  const [testInput, setTestInput] = React.useState("");
  const [testResult, setTestResult] = React.useState<Record<string, unknown> | null>(null);

  async function create() {
    setSaving(true);
    try {
      await apiFetch("POST", "/api/apm/pipelines", token, form);
      showToast("Pipeline created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setSaving(false);
  }

  async function testPipeline(pipeId: number) {
    try {
      const res = await apiFetch("POST", `/api/apm/pipelines/${pipeId}/test`, token, { message: testInput }) as { input: string; output: Record<string, unknown> };
      setTestResult(res.output);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function toggleEnabled(p: LogPipeline) {
    try {
      await apiFetch("PATCH", `/api/apm/pipelines/${p.id}`, token, { enabled: !p.enabled });
      showToast(p.enabled ? "Disabled" : "Enabled", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function deletePipeline(id: number) {
    if (!confirm("Delete pipeline?")) return;
    try {
      await apiFetch("DELETE", `/api/apm/pipelines/${id}`, token);
      showToast("Deleted", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Log Parsing Pipelines</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Pipeline</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Pipeline name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" placeholder="Source filter (e.g. nginx)" value={form.source_filter} onChange={e => setForm(f => ({ ...f, source_filter: e.target.value }))} />
          </div>
          <h5 style={{ marginBottom: 6 }}>Rules</h5>
          {form.rules.map((rule, i) => (
            <div key={i} style={{ display: "flex", gap: 8, marginBottom: 6 }}>
              <select className="filter-select" style={{ width: 100 }} value={rule.type} onChange={e => { const rules = [...form.rules]; rules[i] = { ...rules[i], type: e.target.value }; setForm(f => ({ ...f, rules })); }}>
                <option value="regex">regex</option>
                <option value="json">json</option>
                <option value="kv">key=value</option>
                <option value="grok">grok</option>
              </select>
              <input className="filter-select" style={{ flex: 2 }} placeholder="Pattern" value={rule.pattern} onChange={e => { const rules = [...form.rules]; rules[i] = { ...rules[i], pattern: e.target.value }; setForm(f => ({ ...f, rules })); }} />
              <input className="filter-select" placeholder="Target field" value={rule.target_field ?? ""} onChange={e => { const rules = [...form.rules]; rules[i] = { ...rules[i], target_field: e.target.value }; setForm(f => ({ ...f, rules })); }} />
              <button className="ghost small" onClick={() => setForm(f => ({ ...f, rules: f.rules.filter((_, j) => j !== i) }))}><X size={12} /></button>
            </div>
          ))}
          <button className="ghost small" onClick={() => setForm(f => ({ ...f, rules: [...f.rules, { type: "regex", pattern: "", target_field: "extracted" }] }))}><Plus size={13} />Add Rule</button>
          <div style={{ marginTop: 10 }}>
            <button className="primary small" onClick={create} disabled={saving}>{saving ? "Saving…" : "Create"}</button>
            <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}
      {pipes.loading ? <p className="muted">Loading…</p> : pipes.data.map(p => (
        <div key={p.id} className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
            <div>
              <strong>{p.name}</strong>
              {p.source_filter && <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>filter: {p.source_filter}</span>}
              <span className={`pill ${p.enabled ? "low" : "medium"}`} style={{ marginLeft: 8 }}>{p.enabled ? "enabled" : "disabled"}</span>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="ghost small" onClick={() => toggleEnabled(p)}>{p.enabled ? "Disable" : "Enable"}</button>
              {isAdmin && <button className="ghost small" onClick={() => deletePipeline(p.id)}><Trash2 size={13} /></button>}
            </div>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
            {p.rules.map((r, i) => (
              <span key={i} style={{ background: "var(--surface-2)", borderRadius: 4, padding: "2px 8px", fontSize: 12 }}>
                <code>{r.type}</code>: {r.pattern.substring(0, 40)}{r.pattern.length > 40 ? "…" : ""}
              </span>
            ))}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <input className="filter-select" style={{ flex: 1 }} placeholder="Test log message…" value={testInput} onChange={e => setTestInput(e.target.value)} />
            <button className="ghost small" onClick={() => testPipeline(p.id)}><TestTube2 size={13} />Test</button>
          </div>
          {testResult && (
            <pre style={{ fontSize: 11, background: "var(--surface-2)", padding: 8, borderRadius: 6, marginTop: 8, overflow: "auto" }}>{JSON.stringify(testResult, null, 2)}</pre>
          )}
        </div>
      ))}
      {!pipes.loading && pipes.data.length === 0 && <p className="muted">No log pipelines configured.</p>}
    </div>
  );
}

// ── Phase 9: APM Service Map ───────────────────────────────────────────────────

export function ApmServiceMapTab({ token }: { token: string }) {
  const [hours, setHours] = React.useState(24);
  const [refresh, setRefresh] = React.useState(0);
  const map = useApi<ServiceMap | null>(`/api/apm/service-map?hours=${hours}`, null, token, refresh);

  function _layoutMap(m: ServiceMap) {
    const pos: Record<string, { x: number; y: number }> = {};
    const cols = Math.ceil(Math.sqrt(m.nodes.length));
    m.nodes.forEach((n, i) => {
      pos[n.id] = { x: 80 + (i % cols) * 160, y: 60 + Math.floor(i / cols) * 120 };
    });
    return pos;
  }

  if (!map.data || map.data.nodes.length === 0) {
    return (
      <div>
        <div className="panel-header">
          <h3>Service Dependency Map</h3>
          <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
        </div>
        {map.loading ? <p className="muted">Loading…</p> : (
          <p className="muted">No services registered yet. Instrument your services with the APM agent and tag spans with <code>upstream_service</code> to show dependencies.</p>
        )}
      </div>
    );
  }

  const m = map.data;
  const pos = _layoutMap(m);
  const svgW = Math.max(600, Math.ceil(Math.sqrt(m.nodes.length)) * 160 + 100);
  const svgH = Math.max(300, Math.ceil(m.nodes.length / Math.ceil(Math.sqrt(m.nodes.length))) * 120 + 80);

  return (
    <div>
      <div className="panel-header">
        <h3>Service Dependency Map</h3>
        <select className="filter-select" value={hours} onChange={e => { setHours(Number(e.target.value)); setRefresh(v => v + 1); }}>
          <option value={6}>Last 6h</option>
          <option value={24}>Last 24h</option>
        </select>
        <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
      </div>
      <div className="card" style={{ overflow: "auto" }}>
        <svg width={svgW} height={svgH} style={{ display: "block" }}>
          <defs>
            <marker id="svc-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
              <path d="M0,0 L0,6 L8,3 z" fill="#64748b" />
            </marker>
          </defs>
          {m.edges.map((e, i) => {
            const s = pos[e.source];
            const t = pos[e.target];
            if (!s || !t) return null;
            return (
              <g key={i}>
                <line x1={s.x + 52} y1={s.y + 20} x2={t.x + 52} y2={t.y + 20}
                  stroke="#475569" strokeWidth={2} strokeDasharray={e.call_count > 100 ? undefined : "4 2"}
                  markerEnd="url(#svc-arrow)" opacity={0.7} />
                <text x={(s.x + t.x) / 2 + 50} y={(s.y + t.y) / 2 + 18} fontSize={9} fill="#94a3b8" textAnchor="middle">
                  {e.call_count}x
                </text>
              </g>
            );
          })}
          {m.nodes.map(n => {
            const p = pos[n.id];
            if (!p) return null;
            const errColor = n.error_rate > 5 ? "#ef4444" : n.error_rate > 1 ? "#f97316" : "#22c55e";
            return (
              <g key={n.id}>
                <rect x={p.x} y={p.y} width={104} height={40} rx={6}
                  fill="var(--surface-2)" stroke={errColor} strokeWidth={2} />
                <text x={p.x + 52} y={p.y + 16} fontSize={12} fill="var(--text)" textAnchor="middle" fontWeight="600">
                  {n.name.length > 12 ? n.name.substring(0, 11) + "…" : n.name}
                </text>
                <text x={p.x + 52} y={p.y + 32} fontSize={10} fill={errColor} textAnchor="middle">
                  {n.error_rate}% err {n.avg_latency_ms ? `· ${n.avg_latency_ms}ms` : ""}
                </text>
                <title>{n.name} | {n.total_traces} traces | {n.error_rate}% errors | {n.avg_latency_ms}ms avg</title>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
