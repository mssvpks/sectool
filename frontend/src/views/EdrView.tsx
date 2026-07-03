import React from "react";
import { Globe, RefreshCw, Cpu, Network, FileSearch, Search, Layers, TerminalSquare, ShieldBan, AlertCircle, Zap, CheckCheck, MonitorX, Trash2, Plus, Eye, KeyRound, Play } from "lucide-react";
import { useApi, apiFetch, severityClass, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { Asset, Software, EnrollmentKey, EdrStats, ProcessInfo, NetworkFlow, FimEvent, ThreatIOC, ThreatHit, ResponseAction, ProcessNode } from "../lib/types";

export function EndpointView({ token, isAdmin, assets, software, keys, onCreateKey }: {
  token: string; isAdmin: boolean; assets: Asset[];
  software: Software[]; keys: EnrollmentKey[]; onCreateKey: () => void;
}) {
  const [tab, setTab] = React.useState<"overview" | "console" | "iocs" | "threats" | "response">("overview");
  const { toast, show, clear } = useToast();

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div className="tab-bar">
        <button className={tab === "overview" ? "tab active" : "tab"} onClick={() => setTab("overview")}><TerminalSquare size={16} />Overview</button>
        <button className={tab === "console" ? "tab active" : "tab"} onClick={() => setTab("console")}><Cpu size={16} />EDR Console</button>
        <button className={tab === "iocs" ? "tab active" : "tab"} onClick={() => setTab("iocs")}><ShieldBan size={16} />IOCs</button>
        <button className={tab === "threats" ? "tab active" : "tab"} onClick={() => setTab("threats")}><AlertCircle size={16} />Threats</button>
        <button className={tab === "response" ? "tab active" : "tab"} onClick={() => setTab("response")}><Zap size={16} />Response</button>
      </div>
      {tab === "overview" && (
        <section className="grid two">
          <div className="panel">
            <div className="panel-title"><h2>Software inventory</h2><span>{software.length} packages</span></div>
            <div className="compact-list">{software.map(i => <p key={i.id}><strong>{i.name}</strong> {i.version} | {i.vendor}</p>)}</div>
          </div>
          <div className="panel">
            <div className="panel-title"><h2>Agent enrollment</h2><button className="primary small" onClick={onCreateKey}><KeyRound size={16} />New key</button></div>
            <div className="compact-list">{keys.map(k => <p key={k.id}><strong>{k.name}</strong> prefix {k.prefix} | {k.is_active ? "Active" : "Disabled"}</p>)}</div>
          </div>
        </section>
      )}
      {tab === "console" && <EdrConsole token={token} assets={assets} />}
      {tab === "iocs" && <IocPanel token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "threats" && <ThreatsPanel token={token} showToast={show} />}
      {tab === "response" && <ResponsePanel token={token} isAdmin={isAdmin} assets={assets} showToast={show} />}
    </div>
  );
}

export function EdrConsole({ token, assets }: { token: string; assets: Asset[] }) {
  const [assetId, setAssetId] = React.useState<number | null>(assets[0]?.id ?? null);
  const [tab, setTab] = React.useState<"processes" | "tree" | "network" | "fim" | "hunt">("processes");
  const [search, setSearch] = React.useState("");
  const [huntQuery, setHuntQuery] = React.useState("");
  const [huntResult, setHuntResult] = React.useState<{ query: string; total: number; results: Record<string, unknown[]> } | null>(null);
  const [hunting, setHunting] = React.useState(false);
  const [refresh, setRefresh] = React.useState(0);

  const statsApi = useApi<EdrStats>("/api/edr/stats", { active_iocs: 0, open_threats: 0, fim_events: 0, pending_actions: 0 }, token, refresh);
  const processApi = useApi<ProcessInfo[]>(assetId ? `/api/edr/assets/${assetId}/processes?limit=200` : "", [], token, refresh);
  const networkApi = useApi<NetworkFlow[]>(assetId ? `/api/edr/assets/${assetId}/network?limit=200` : "", [], token, refresh);
  const fimApi = useApi<FimEvent[]>(assetId ? `/api/edr/fim?asset_id=${assetId}` : "/api/edr/fim", [], token, refresh);

  const filteredProcs = search
    ? processApi.data.filter(p => p.name.toLowerCase().includes(search.toLowerCase()) || (p.cmd_line || "").toLowerCase().includes(search.toLowerCase()))
    : processApi.data;

  async function hunt() {
    if (!huntQuery.trim()) return;
    setHunting(true);
    try {
      const r = await apiFetch("POST", "/api/edr/hunt", token, { query: huntQuery }) as { query: string; total: number; results: Record<string, unknown[]> };
      setHuntResult(r);
    } catch (e: unknown) { console.error(e); }
    finally { setHunting(false); }
  }

  return (
    <div>
      {/* Stats */}
      <div className="edr-stats-row">
        {[
          { label: "Active IOCs", value: statsApi.data.active_iocs, icon: <ShieldBan size={18} />, color: "#7c3aed" },
          { label: "Open Threats", value: statsApi.data.open_threats, icon: <AlertCircle size={18} />, color: "#dc2626" },
          { label: "FIM Events", value: statsApi.data.fim_events, icon: <FileSearch size={18} />, color: "#d97706" },
          { label: "Pending Actions", value: statsApi.data.pending_actions, icon: <Zap size={18} />, color: "#0284c7" },
        ].map(({ label, value, icon, color }) => (
          <div key={label} className="edr-stat-card">
            <div style={{ color }}>{icon}</div>
            <span style={{ fontSize: 24, fontWeight: 800, color }}>{value}</span>
            <small>{label}</small>
          </div>
        ))}
      </div>

      {/* Asset selector */}
      <div className="edr-asset-bar">
        <Globe size={16} />
        <select className="filter-select" value={assetId ?? ""} onChange={e => setAssetId(Number(e.target.value))}>
          <option value="">— Select asset —</option>
          {assets.map(a => <option key={a.id} value={a.id}>{a.hostname} ({a.ip_address})</option>)}
        </select>
        <button className="icon-btn" onClick={() => setRefresh(v => v + 1)} title="Refresh"><RefreshCw size={15} /></button>
        <div style={{ flex: 1 }} />
        <div className="tab-bar" style={{ margin: 0, borderBottom: "none" }}>
          <button className={tab === "processes" ? "tab active" : "tab"} onClick={() => setTab("processes")}><Cpu size={14} />Processes</button>
          <button className={tab === "tree" ? "tab active" : "tab"} onClick={() => setTab("tree")}><Layers size={14} />Process Tree</button>
          <button className={tab === "network" ? "tab active" : "tab"} onClick={() => setTab("network")}><Network size={14} />Network</button>
          <button className={tab === "fim" ? "tab active" : "tab"} onClick={() => setTab("fim")}><FileSearch size={14} />FIM</button>
          <button className={tab === "hunt" ? "tab active" : "tab"} onClick={() => setTab("hunt")}><Search size={14} />Hunt</button>
        </div>
      </div>

      {/* Process list */}
      {tab === "processes" && (
        <div className="panel">
          <div className="panel-title">
            <h2>Running Processes</h2>
            <input className="filter-select" style={{ maxWidth: 220 }} placeholder="Search name or cmdline…" value={search} onChange={e => setSearch(e.target.value)} />
            <span>{filteredProcs.length} results</span>
          </div>
          {!assetId ? <p className="muted" style={{ padding: 16 }}>Select an asset above.</p> : (
            <div className="edr-proc-table">
              <div className="edr-proc-head"><span>PID</span><span>Name</span><span>User</span><span>CPU%</span><span>Mem MB</span><span>Command</span></div>
              {filteredProcs.map(p => (
                <div className="edr-proc-row" key={p.id}>
                  <span className="mono">{p.pid}</span>
                  <span><strong>{p.name}</strong></span>
                  <span className="muted small">{p.username}</span>
                  <span className={p.cpu_percent > 50 ? "text-red" : ""}>{p.cpu_percent.toFixed(1)}</span>
                  <span>{p.memory_mb.toFixed(0)}</span>
                  <span className="mono small edr-cmdline" title={p.cmd_line}>{p.cmd_line}</span>
                </div>
              ))}
              {filteredProcs.length === 0 && <p className="muted" style={{ padding: 16 }}>No processes found.</p>}
            </div>
          )}
        </div>
      )}

      {/* Process tree */}
      {tab === "tree" && assetId && <ProcessTreeView token={token} assetId={assetId} />}
      {tab === "tree" && !assetId && <p className="muted" style={{ padding: 16 }}>Select an asset above.</p>}

      {/* Network flows */}
      {tab === "network" && (
        <div className="panel">
          <div className="panel-title"><h2>Network Connections</h2><span>{networkApi.data.length} flows</span></div>
          {!assetId ? <p className="muted" style={{ padding: 16 }}>Select an asset above.</p> : (
            <div className="edr-net-table">
              <div className="edr-net-head"><span>Protocol</span><span>Local</span><span>Remote</span><span>State</span><span>Process</span><span>PID</span></div>
              {networkApi.data.map(f => (
                <div className="edr-net-row" key={f.id}>
                  <span><span className="pill medium">{f.protocol}</span></span>
                  <span className="mono small">{f.local_addr}:{f.local_port}</span>
                  <span className="mono small">{f.remote_addr ? `${f.remote_addr}:${f.remote_port}` : "—"}</span>
                  <span className="muted small">{f.state}</span>
                  <span>{f.process_name}</span>
                  <span className="muted small">{f.pid}</span>
                </div>
              ))}
              {networkApi.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No connections recorded.</p>}
            </div>
          )}
        </div>
      )}

      {/* FIM events */}
      {tab === "fim" && (
        <div className="panel">
          <div className="panel-title"><h2>File Integrity Monitoring</h2><span>{fimApi.data.length} events</span></div>
          <div className="edr-fim-table">
            <div className="edr-fim-head"><span>Type</span><span>Path</span><span>Hash</span><span>Asset</span><span>Time</span></div>
            {fimApi.data.map(e => (
              <div className="edr-fim-row" key={e.id}>
                <span><span className={`pill ${e.event_type === "deleted" ? "critical" : e.event_type === "modified" ? "high" : "low"}`}>{e.event_type}</span></span>
                <span className="mono small">{e.path}</span>
                <span className="mono small muted">{e.file_hash?.slice(0, 12) || "—"}</span>
                <span className="muted small">{e.asset_hostname}</span>
                <span className="muted small">{fmtDate(e.captured_at)}</span>
              </div>
            ))}
            {fimApi.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No FIM events recorded.</p>}
          </div>
        </div>
      )}

      {/* Threat hunt */}
      {tab === "hunt" && (
        <div>
          <div className="panel" style={{ marginBottom: 16 }}>
            <div className="panel-title"><h2>Threat Hunt</h2></div>
            <div className="edr-hunt-bar">
              <input
                className="filter-select" style={{ flex: 1 }}
                placeholder="Search processes, network, FIM… e.g. powershell, 192.168.1.1"
                value={huntQuery} onChange={e => setHuntQuery(e.target.value)}
                onKeyDown={e => e.key === "Enter" && hunt()}
              />
              <button className="primary" onClick={hunt} disabled={hunting}><Search size={15} />{hunting ? "Hunting…" : "Hunt"}</button>
            </div>
          </div>
          {huntResult && (
            <div className="panel">
              <div className="panel-title"><h2>Results for "{huntResult.query}"</h2><span>{huntResult.total} matches</span></div>
              {Object.entries(huntResult.results).map(([src, items]) => items.length > 0 && (
                <div key={src} style={{ marginBottom: 20 }}>
                  <h3 style={{ fontSize: 13, fontWeight: 600, textTransform: "capitalize", color: "#475569", marginBottom: 8 }}>{src} ({items.length})</h3>
                  <div className="compact-list">
                    {(items as Record<string, unknown>[]).map((item, i) => (
                      <p key={i} className="mono small">{JSON.stringify(item).slice(0, 120)}</p>
                    ))}
                  </div>
                </div>
              ))}
              {huntResult.total === 0 && <p className="muted" style={{ padding: 16 }}>No matches found.</p>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function IocPanel({ token, isAdmin, showToast }: {
  token: string; isAdmin: boolean;
  showToast: (m: string, t?: "success" | "error" | "info") => void;
}) {
  const [refresh, setRefresh] = React.useState(0);
  const iocs = useApi<ThreatIOC[]>("/api/edr/iocs?active_only=false", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ ioc_type: "ip", value: "", description: "", severity: "High", source: "Manual" });
  const [saving, setSaving] = React.useState(false);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  async function save(ev: React.FormEvent) {
    ev.preventDefault(); setSaving(true);
    try {
      await apiFetch("POST", "/api/edr/iocs", token, form);
      showToast("IOC added");
      setShowForm(false);
      setForm({ ioc_type: "ip", value: "", description: "", severity: "High", source: "Manual" });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  async function toggleActive(ioc: ThreatIOC) {
    try {
      await apiFetch("PATCH", `/api/edr/iocs/${ioc.id}`, token, { active: !ioc.active });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function deleteIoc(id: number) {
    if (!confirm("Delete this IOC?")) return;
    try {
      await apiFetch("DELETE", `/api/edr/iocs/${id}`, token);
      showToast("IOC deleted");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  return (
    <div className="panel">
      <div className="panel-title">
        <h2>IOC Database</h2>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add IOC</button>}
        <span>{iocs.data.filter(i => i.active).length} active / {iocs.data.length} total</span>
      </div>

      {showForm && (
        <form onSubmit={save} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 16, marginBottom: 16 }}>
          <div className="form-row">
            <label>Type<select value={form.ioc_type} onChange={set("ioc_type")}>
              {["ip", "domain", "hash", "process", "cmdline"].map(t => <option key={t} value={t}>{t}</option>)}
            </select></label>
            <label>Severity<select value={form.severity} onChange={set("severity")}>
              {["Critical","High","Medium","Low"].map(s => <option key={s} value={s}>{s}</option>)}
            </select></label>
            <label>Source<input value={form.source} onChange={set("source")} placeholder="ThreatFeed / Manual" /></label>
          </div>
          <label>Value<input required value={form.value} onChange={set("value")} placeholder="1.2.3.4 / evil.com / abc123hash" /></label>
          <label>Description<textarea rows={2} value={form.description} onChange={set("description")} placeholder="Context or reference…" /></label>
          <div className="form-actions">
            <button type="submit" className="primary small" disabled={saving}>{saving ? "Saving…" : "Add IOC"}</button>
            <button type="button" className="ghost small" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </form>
      )}

      <div className="edr-ioc-table">
        <div className="edr-ioc-head"><span>Type</span><span>Value</span><span>Severity</span><span>Source</span><span>Active</span><span>Actions</span></div>
        {iocs.data.map(ioc => (
          <div className="edr-ioc-row" key={ioc.id}>
            <span><span className="pill medium">{ioc.ioc_type}</span></span>
            <span className="mono small" title={ioc.value}>{ioc.value.length > 40 ? ioc.value.slice(0, 40) + "…" : ioc.value}</span>
            <span><span className={severityClass(ioc.severity)}>{ioc.severity}</span></span>
            <span className="muted small">{ioc.source}</span>
            <span>{ioc.active ? <CheckCheck size={16} className="text-green" /> : <MonitorX size={16} className="muted" />}</span>
            <span className="edr-row-actions">
              <button className="ghost small" onClick={() => toggleActive(ioc)}>{ioc.active ? "Disable" : "Enable"}</button>
              {isAdmin && <button className="icon-btn danger" onClick={() => deleteIoc(ioc.id)}><Trash2 size={13} /></button>}
            </span>
          </div>
        ))}
        {iocs.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No IOCs defined. Add the first indicator above.</p>}
      </div>
    </div>
  );
}

export function ThreatsPanel({ token, showToast }: {
  token: string;
  showToast: (m: string, t?: "success" | "error" | "info") => void;
}) {
  const [refresh, setRefresh] = React.useState(0);
  const [reviewedFilter, setReviewedFilter] = React.useState<"" | "false" | "true">("");
  const queryPart = reviewedFilter !== "" ? `?reviewed=${reviewedFilter}` : "";
  const threats = useApi<ThreatHit[]>(`/api/edr/threats${queryPart}`, [], token, refresh);

  async function markReviewed(id: number) {
    try {
      await apiFetch("PATCH", `/api/edr/threats/${id}/review`, token, {});
      showToast("Marked as reviewed");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  return (
    <div className="panel">
      <div className="panel-title">
        <h2>Threat Hits</h2>
        <select className="filter-select" value={reviewedFilter} onChange={e => setReviewedFilter(e.target.value as "" | "false" | "true")}>
          <option value="">All</option>
          <option value="false">Open</option>
          <option value="true">Reviewed</option>
        </select>
        <span>{threats.data.length} hits</span>
      </div>
      <div className="edr-threat-table">
        <div className="edr-threat-head"><span>IOC Type</span><span>Matched Value</span><span>Asset</span><span>Severity</span><span>Matched At</span><span>Status</span><span>Action</span></div>
        {threats.data.map(h => (
          <div className={`edr-threat-row ${h.reviewed ? "reviewed" : ""}`} key={h.id}>
            <span><span className="pill medium">{h.ioc.ioc_type}</span></span>
            <span className="mono small" title={h.matched_value}>{h.matched_value.slice(0, 40)}</span>
            <span className="muted small">{h.asset_hostname}</span>
            <span><span className={severityClass(h.ioc.severity)}>{h.ioc.severity}</span></span>
            <span className="muted small">{fmtDate(h.matched_at)}</span>
            <span>{h.reviewed ? <span className="pill low">Reviewed</span> : <span className="pill critical">Open</span>}</span>
            <span>{!h.reviewed && <button className="ghost small" onClick={() => markReviewed(h.id)}><Eye size={13} />Review</button>}</span>
          </div>
        ))}
        {threats.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No threat hits. IOC matching runs on each agent check-in.</p>}
      </div>
    </div>
  );
}

export function ResponsePanel({ token, isAdmin, assets, showToast }: {
  token: string; isAdmin: boolean; assets: Asset[];
  showToast: (m: string, t?: "success" | "error" | "info") => void;
}) {
  const [refresh, setRefresh] = React.useState(0);
  const actions = useApi<ResponseAction[]>("/api/edr/response", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ asset_id: "", action_type: "isolate", target: "", parameters: "" });
  const [saving, setSaving] = React.useState(false);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  async function dispatch(ev: React.FormEvent) {
    ev.preventDefault(); setSaving(true);
    try {
      const params = form.parameters ? JSON.parse(form.parameters) : {};
      await apiFetch("POST", `/api/edr/response/${form.asset_id}`, token, { action_type: form.action_type, target: form.target, parameters: params });
      showToast("Response action dispatched");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  const statusColor = (s: string) => s === "completed" ? "low" : s === "failed" ? "critical" : s === "running" ? "medium" : "high";

  return (
    <div className="panel">
      <div className="panel-title">
        <h2>Response Actions</h2>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Action</button>}
        <span>{actions.data.length} records</span>
      </div>

      {showForm && isAdmin && (
        <form onSubmit={dispatch} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 16, marginBottom: 16 }}>
          <div className="form-row">
            <label>Asset<select required value={form.asset_id} onChange={set("asset_id")}>
              <option value="">— Select —</option>
              {assets.map(a => <option key={a.id} value={a.id}>{a.hostname}</option>)}
            </select></label>
            <label>Action<select value={form.action_type} onChange={set("action_type")}>
              {["isolate","kill_process","block_ip","collect_forensics"].map(a => <option key={a} value={a}>{a}</option>)}
            </select></label>
          </div>
          <div className="form-row">
            <label>Target (PID / IP / path)<input value={form.target} onChange={set("target")} placeholder="3182 / 1.2.3.4 / /etc/passwd" /></label>
            <label>Parameters (JSON)<input value={form.parameters} onChange={set("parameters")} placeholder='{"reason":"IOC hit"}' /></label>
          </div>
          <div className="form-actions">
            <button type="submit" className="primary small" disabled={saving}>{saving ? "Dispatching…" : "Dispatch"}</button>
            <button type="button" className="ghost small" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </form>
      )}

      <div className="edr-response-table">
        <div className="edr-response-head"><span>Asset</span><span>Action</span><span>Target</span><span>Status</span><span>Initiated By</span><span>Time</span><span>Result</span></div>
        {actions.data.map(a => (
          <div className="edr-response-row" key={a.id}>
            <span className="muted small">{a.asset_hostname}</span>
            <span><strong>{a.action_type}</strong></span>
            <span className="mono small">{a.target || "—"}</span>
            <span><span className={`pill ${statusColor(a.status)}`}>{a.status}</span></span>
            <span className="muted small">{a.initiated_by}</span>
            <span className="muted small">{fmtDate(a.initiated_at)}</span>
            <span className="muted small">{a.result || "—"}</span>
          </div>
        ))}
        {actions.data.length === 0 && <p className="muted" style={{ padding: 16 }}>No response actions yet.</p>}
      </div>
    </div>
  );
}

export function ProcessTreeNode({ node, depth = 0 }: { node: ProcessNode; depth?: number }) {
  const [expanded, setExpanded] = React.useState(depth < 2);
  const hasChildren = node.children.length > 0;
  return (
    <div style={{ marginLeft: depth * 20 }}>
      <div style={{ display: "flex", gap: 8, alignItems: "center", padding: "3px 4px", borderRadius: 4, cursor: hasChildren ? "pointer" : "default", background: depth === 0 ? "var(--surface-2)" : "transparent" }}
        onClick={() => hasChildren && setExpanded(!expanded)}>
        {hasChildren ? <span style={{ fontSize: 10, color: "var(--muted)", userSelect: "none" }}>{expanded ? "▼" : "▶"}</span> : <span style={{ width: 12 }} />}
        <span style={{ fontFamily: "monospace", fontSize: 12, fontWeight: depth === 0 ? 600 : 400 }}>{node.name}</span>
        <span className="muted" style={{ fontSize: 11 }}>PID {node.pid}</span>
        {node.cpu_percent > 0 && <span className="pill medium" style={{ fontSize: 10 }}>CPU {node.cpu_percent.toFixed(1)}%</span>}
        {node.memory_mb > 0 && <span className="pill low" style={{ fontSize: 10 }}>{node.memory_mb.toFixed(0)} MB</span>}
        {node.username && <span className="muted" style={{ fontSize: 11 }}>{node.username}</span>}
      </div>
      {expanded && node.children.map(child => <ProcessTreeNode key={child.pid} node={child} depth={depth + 1} />)}
    </div>
  );
}

export function ProcessTreeView({ token, assetId }: { token: string; assetId: number }) {
  const [refresh, setRefresh] = React.useState(0);
  const tree = useApi<ProcessNode[]>(`/api/enterprise/assets/${assetId}/process-tree`, [], token, refresh);

  return (
    <div className="panel">
      <div className="panel-title"><h2>Process Tree</h2><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} />Refresh</button></div>
      {tree.loading ? <p className="muted">Loading…</p> : tree.data.length === 0 ? (
        <p className="muted">No process data. Agent must submit process snapshot.</p>
      ) : (
        <div style={{ maxHeight: 500, overflowY: "auto" }}>
          {tree.data.map(node => <ProcessTreeNode key={node.pid} node={node} />)}
        </div>
      )}
    </div>
  );
}
