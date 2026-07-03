import React from "react";
import { Plus, Trash2, RefreshCw, Search, Play, BarChart2, Lock, Package, ChevronRight, AlertTriangle, AlertCircle, Bug, CheckCheck, CheckCircle2, Gauge, X, HardDrive, FileSearch, Binary, Share2, Network, Globe, Cloud, Box } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { MetricCard, useToast } from "../lib/components";
import type { ScanTarget, ScanResult, BehaviorEvent, CorrelatedAlert, EpssEntry, NetworkScanJob, NetworkHost, DastJob, CspmFindingT, CspmRuleT, ContainerJob, ContainerFindingT, CertScan } from "../lib/types";

type DastFindingT = { id: number; severity: string; name: string; description: string | null; template_id: string | null; cve: string | null; matched_url: string | null; status: string };

export function ScannerView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"targets" | "results" | "behavior" | "correlations" | "epss" | "network" | "dast" | "cspm" | "containers" | "ssl">("targets");
  const { show } = useToast();
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "targets" ? "active" : ""} onClick={() => setTab("targets")}><HardDrive size={15} />Scan Targets</button>
        <button className={tab === "results" ? "active" : ""} onClick={() => setTab("results")}><FileSearch size={15} />Results</button>
        <button className={tab === "behavior" ? "active" : ""} onClick={() => setTab("behavior")}><Binary size={15} />Behavioral</button>
        <button className={tab === "correlations" ? "active" : ""} onClick={() => setTab("correlations")}><Share2 size={15} />Correlations</button>
        <button className={tab === "epss" ? "active" : ""} onClick={() => setTab("epss")}><BarChart2 size={15} />EPSS</button>
        <button className={tab === "network" ? "active" : ""} onClick={() => setTab("network")}><Network size={15} />Network Scan</button>
        <button className={tab === "dast" ? "active" : ""} onClick={() => setTab("dast")}><Globe size={15} />DAST</button>
        <button className={tab === "cspm" ? "active" : ""} onClick={() => setTab("cspm")}><Cloud size={15} />CSPM</button>
        <button className={tab === "containers" ? "active" : ""} onClick={() => setTab("containers")}><Box size={15} />Containers</button>
        <button className={tab === "ssl" ? "active" : ""} onClick={() => setTab("ssl")}><Lock size={15} />SSL / Certs</button>
      </div>
      {tab === "targets" && <ScanTargetsTab token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "results" && <ScanResultsTab token={token} showToast={show} />}
      {tab === "behavior" && <BehaviorTab token={token} showToast={show} />}
      {tab === "correlations" && <CorrelationsTab token={token} showToast={show} />}
      {tab === "epss" && <EpssTab token={token} showToast={show} />}
      {tab === "network" && <NetworkScanTab token={token} showToast={show} />}
      {tab === "dast" && <DastTab token={token} showToast={show} />}
      {tab === "cspm" && <CspmTab token={token} showToast={show} />}
      {tab === "containers" && <ContainerScanTab token={token} showToast={show} />}
      {tab === "ssl" && <SslCertTab token={token} showToast={show} />}
    </div>
  );
}

export function ScanTargetsTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const targets = useApi<ScanTarget[]>("/api/scan/targets", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", target_type: "ssh", host: "", port: "22", username: "", credential_type: "password", credential: "" });
  const [saving, setSaving] = React.useState(false);
  const [running, setRunning] = React.useState<number | null>(null);

  async function createTarget() {
    setSaving(true);
    try {
      await apiFetch("POST", "/api/scan/targets", token, { ...form, port: parseInt(form.port) });
      showToast("Target created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setSaving(false);
  }

  async function runScan(id: number) {
    setRunning(id);
    try {
      await apiFetch("POST", `/api/scan/targets/${id}/run`, token);
      showToast("Scan started", "success");
      setTimeout(() => setRefresh(v => v + 1), 2000);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setRunning(null);
  }

  async function deleteTarget(id: number) {
    if (!confirm("Delete this scan target?")) return;
    try {
      await apiFetch("DELETE", `/api/scan/targets/${id}`, token);
      showToast("Deleted", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Scan Targets</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Add Target</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Target name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.target_type} onChange={e => setForm(f => ({ ...f, target_type: e.target.value, port: e.target.value === "ssh" ? "22" : "443" }))}>
              <option value="ssh">SSH (credentialed)</option>
              <option value="webapp">Web App</option>
            </select>
            <input className="filter-select" placeholder="Host / IP" value={form.host} onChange={e => setForm(f => ({ ...f, host: e.target.value }))} />
            <input className="filter-select" placeholder="Port" value={form.port} onChange={e => setForm(f => ({ ...f, port: e.target.value }))} />
            {form.target_type === "ssh" && <>
              <input className="filter-select" placeholder="Username" value={form.username} onChange={e => setForm(f => ({ ...f, username: e.target.value }))} />
              <select className="filter-select" value={form.credential_type} onChange={e => setForm(f => ({ ...f, credential_type: e.target.value }))}>
                <option value="password">Password</option>
                <option value="key">SSH Key</option>
              </select>
              <input className="filter-select" placeholder={form.credential_type === "key" ? "Paste PEM key" : "Password"} type={form.credential_type === "password" ? "password" : "text"} value={form.credential} onChange={e => setForm(f => ({ ...f, credential: e.target.value }))} />
            </>}
          </div>
          <button className="primary small" onClick={createTarget} disabled={saving}>{saving ? "Saving…" : "Create"}</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {targets.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Name</th><th>Type</th><th>Host</th><th>Port</th><th>Last Scan</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {targets.data.map(t => (
              <tr key={t.id}>
                <td style={{ fontWeight: 600 }}>{t.name}</td>
                <td><span className="pill medium">{t.target_type}</span></td>
                <td>{t.host}</td>
                <td>{t.port}</td>
                <td className="muted">{fmtDate(t.last_scan_at)}</td>
                <td>{t.last_scan_status ? <span className={`pill ${t.last_scan_status === "completed" ? "low" : t.last_scan_status === "failed" ? "critical" : "medium"}`}>{t.last_scan_status}</span> : <span className="muted">—</span>}</td>
                <td>
                  <button className="ghost small" onClick={() => runScan(t.id)} disabled={running === t.id}><Play size={13} />{running === t.id ? "Running…" : "Scan"}</button>
                  {isAdmin && <button className="ghost small" style={{ marginLeft: 4 }} onClick={() => deleteTarget(t.id)}><Trash2 size={13} /></button>}
                </td>
              </tr>
            ))}
            {targets.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No scan targets configured.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function ScanResultsTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh] = React.useState(0);
  const results = useApi<ScanResult[]>("/api/scan/results?limit=50", [], token, refresh);
  const [selected, setSelected] = React.useState<ScanResult | null>(null);

  async function loadDetail(r: ScanResult) {
    try {
      const detail = await apiFetch("GET", `/api/scan/results/${r.id}`, token) as ScanResult;
      setSelected(detail);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  if (selected) {
    const data = selected.data as Record<string, unknown> | undefined;
    const findings = (data?.findings as { type: string; severity: string; title: string; description?: string }[]) || [];
    return (
      <div>
        <button className="ghost small" onClick={() => setSelected(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} />Back</button>
        <div className="card" style={{ marginTop: 12 }}>
          <h4 style={{ marginBottom: 8 }}>Scan #{selected.id} — {selected.scan_type} — {selected.status}</h4>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10, marginBottom: 12 }}>
            <MetricCard label="Findings" value={selected.findings_count ?? 0} icon={<Bug size={16} />} tone="critical" />
            <MetricCard label="High" value={selected.high_count ?? 0} icon={<AlertTriangle size={16} />} tone="high" />
            <MetricCard label="Medium" value={selected.medium_count ?? 0} icon={<AlertCircle size={16} />} tone="medium" />
            <MetricCard label="Duration" value={selected.started_at && selected.finished_at ? `${Math.round((new Date(selected.finished_at).getTime() - new Date(selected.started_at).getTime()) / 1000)}s` : "—"} icon={<Gauge size={16} />} tone="low" />
          </div>
          {findings.length > 0 && (
            <div>
              <h5 style={{ marginBottom: 8 }}>Findings</h5>
              {findings.map((f, i) => (
                <div key={i} style={{ background: "var(--surface-2)", borderRadius: 6, padding: 10, marginBottom: 6 }}>
                  <div style={{ display: "flex", gap: 8, marginBottom: 4 }}>
                    <span className={`pill ${f.severity?.toLowerCase() ?? "medium"}`}>{f.severity}</span>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{f.title}</span>
                  </div>
                  {f.description && <p style={{ fontSize: 12, margin: 0, color: "var(--muted)" }}>{f.description}</p>}
                </div>
              ))}
            </div>
          )}
          {data?.os_info != null && <pre style={{ fontSize: 11, background: "var(--surface-2)", padding: 8, borderRadius: 6, overflow: "auto" }}>{JSON.stringify(data.os_info, null, 2)}</pre>}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-header"><h3>Scan Results</h3><button className="ghost small" onClick={() => window.location.reload()}><RefreshCw size={14} /></button></div>
      {results.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>ID</th><th>Type</th><th>Status</th><th>Findings</th><th>High</th><th>Triggered By</th><th>Started</th><th></th></tr></thead>
          <tbody>
            {results.data.map(r => (
              <tr key={r.id}>
                <td>#{r.id}</td>
                <td><span className="pill medium">{r.scan_type}</span></td>
                <td><span className={`pill ${r.status === "completed" ? "low" : r.status === "failed" ? "critical" : "medium"}`}>{r.status}</span></td>
                <td>{r.findings_count ?? "—"}</td>
                <td>{r.high_count != null ? <span style={{ color: "var(--severity-high)", fontWeight: 600 }}>{r.high_count}</span> : "—"}</td>
                <td className="muted">{r.triggered_by}</td>
                <td className="muted">{fmtDate(r.started_at)}</td>
                <td><button className="ghost small" onClick={() => loadDetail(r)}>View</button></td>
              </tr>
            ))}
            {results.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No scan results yet.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function BehaviorTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const events = useApi<BehaviorEvent[]>("/api/scan/behavior/events?limit=100", [], token, refresh);

  async function markReviewed(id: number) {
    try {
      await apiFetch("PATCH", `/api/scan/behavior/events/${id}/review`, token, {});
      showToast("Marked reviewed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  const tacticColor: Record<string, string> = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };

  return (
    <div>
      <div className="panel-header"><h3>Behavioral Detections</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
      {events.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Rule</th><th>Event Type</th><th>Severity</th><th>MITRE</th><th>Asset</th><th>Status</th><th>Detected</th><th></th></tr></thead>
          <tbody>
            {events.data.map(e => (
              <tr key={e.id}>
                <td style={{ fontWeight: 600 }}>{e.rule_name}</td>
                <td><span className="pill medium">{e.event_type}</span></td>
                <td><span className={`pill ${tacticColor[e.severity] ?? "medium"}`}>{e.severity}</span></td>
                <td><code style={{ fontSize: 11 }}>{e.mitre_technique ?? "—"}</code></td>
                <td className="muted">asset#{e.asset_id}</td>
                <td>{e.reviewed ? <span className="pill low">reviewed</span> : <span className="pill medium">open</span>}</td>
                <td className="muted">{fmtDate(e.created_at)}</td>
                <td>{!e.reviewed && <button className="ghost small" onClick={() => markReviewed(e.id)}><CheckCheck size={13} />Review</button>}</td>
              </tr>
            ))}
            {events.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No behavioral detections.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function CorrelationsTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const corrs = useApi<CorrelatedAlert[]>("/api/scan/correlations?limit=50", [], token, refresh);

  async function resolve(id: number) {
    try {
      await apiFetch("PATCH", `/api/scan/correlations/${id}`, token, { status: "Resolved" });
      showToast("Resolved", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header"><h3>Correlated Alerts</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
      {corrs.loading ? <p className="muted">Loading…</p> : corrs.data.map(c => (
        <div key={c.id} className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 6 }}>
            <div>
              <span className={`pill ${c.severity.toLowerCase()}`} style={{ marginRight: 8 }}>{c.severity}</span>
              <strong>{c.title}</strong>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span className={`pill ${c.status === "Resolved" ? "low" : "high"}`}>{c.status}</span>
              {c.status === "Open" && <button className="ghost small" onClick={() => resolve(c.id)}><CheckCircle2 size={13} />Resolve</button>}
            </div>
          </div>
          <p style={{ fontSize: 13, margin: "0 0 6px" }}>{c.description}</p>
          <div style={{ display: "flex", gap: 16, fontSize: 12, color: "var(--muted)" }}>
            {c.tactic && <span>Tactic: <strong>{c.tactic}</strong></span>}
            <span>Events: {c.behavior_event_ids.length}</span>
            <span>Alerts: {c.alert_ids.length}</span>
            <span>{fmtDate(c.created_at)}</span>
          </div>
        </div>
      ))}
      {!corrs.loading && corrs.data.length === 0 && <p className="muted">No correlated alerts.</p>}
    </div>
  );
}

const SEV_COLOR: Record<string, string> = {
  critical: "critical", high: "high", medium: "medium", low: "low", info: "info", unknown: "medium",
};

export function EpssTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const cache = useApi<EpssEntry[]>("/api/qualys/epss", [], token, refresh);
  const [cveInput, setCveInput] = React.useState("");
  const [fetching, setFetching] = React.useState(false);
  const [bulkInput, setBulkInput] = React.useState("");

  async function lookupSingle() {
    if (!cveInput.trim()) return;
    setFetching(true);
    try {
      const r = await apiFetch("GET", `/api/qualys/epss/${cveInput.trim()}`, token) as EpssEntry;
      showToast(`EPSS for ${r.cve_id}: ${r.epss_probability !== null ? (r.epss_probability * 100).toFixed(2) + "%" : "not found"}`, "info");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setFetching(false);
  }

  async function bulkEnrich() {
    const ids = bulkInput.split(/[\n,\s]+/).map(s => s.trim().toUpperCase()).filter(Boolean);
    if (!ids.length) return;
    setFetching(true);
    try {
      const r = await apiFetch("POST", "/api/qualys/epss/bulk-enrich", token, { cve_ids: ids }) as { enriched: number };
      showToast(`Enriched ${r.enriched} CVEs`, "success");
      setBulkInput("");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setFetching(false);
  }

  return (
    <div>
      <div className="panel-header"><h3>EPSS Scores (FIRST.org)</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 16 }}>
        <div className="card">
          <div style={{ fontWeight: 600, marginBottom: 8, fontSize: 13 }}>Single CVE Lookup</div>
          <div style={{ display: "flex", gap: 8 }}>
            <input className="filter-select" style={{ flex: 1 }} placeholder="CVE-2021-44228" value={cveInput} onChange={e => setCveInput(e.target.value)} onKeyDown={e => e.key === "Enter" && lookupSingle()} />
            <button className="primary small" onClick={lookupSingle} disabled={fetching}><Search size={13} />Lookup</button>
          </div>
        </div>
        <div className="card">
          <div style={{ fontWeight: 600, marginBottom: 8, fontSize: 13 }}>Bulk Enrich</div>
          <textarea className="filter-select" style={{ width: "100%", height: 60, resize: "vertical" }} placeholder={"CVE-2021-44228\nCVE-2024-3094"} value={bulkInput} onChange={e => setBulkInput(e.target.value)} />
          <button className="primary small" style={{ marginTop: 6 }} onClick={bulkEnrich} disabled={fetching}><BarChart2 size={13} />{fetching ? "Fetching…" : "Enrich"}</button>
        </div>
      </div>
      {cache.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>CVE ID</th><th>EPSS Probability</th><th>Percentile</th><th>Score Date</th></tr></thead>
          <tbody>
            {cache.data.map(r => (
              <tr key={r.cve_id}>
                <td style={{ fontWeight: 600 }}>{r.cve_id}</td>
                <td>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <div style={{ width: 80, height: 8, background: "var(--border)", borderRadius: 4, overflow: "hidden" }}>
                      <div style={{ width: `${((r.epss_probability ?? 0) * 100).toFixed(1)}%`, height: "100%", background: (r.epss_probability ?? 0) > 0.5 ? "var(--critical)" : (r.epss_probability ?? 0) > 0.1 ? "var(--high)" : "var(--medium)" }} />
                    </div>
                    <span style={{ fontVariantNumeric: "tabular-nums" }}>{r.epss_probability !== null ? `${((r.epss_probability ?? 0) * 100).toFixed(3)}%` : "—"}</span>
                  </div>
                </td>
                <td>{r.epss_percentile !== null ? `${((r.epss_percentile ?? 0) * 100).toFixed(1)}th` : "—"}</td>
                <td className="muted">{r.score_date || "—"}</td>
              </tr>
            ))}
            {cache.data.length === 0 && <tr><td colSpan={4} className="muted" style={{ textAlign: "center" }}>No EPSS scores cached yet. Use lookup above.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function NetworkScanTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const jobs = useApi<NetworkScanJob[]>("/api/qualys/network-scans", [], token, refresh);
  const [selected, setSelected] = React.useState<NetworkScanJob | null>(null);
  const [hosts, setHosts] = React.useState<NetworkHost[]>([]);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", target: "", scan_type: "portscan", ports: "1-1024,3306,5432,6379,27017,8080,8443" });
  const [running, setRunning] = React.useState<number | null>(null);

  async function create() {
    try {
      const r = await apiFetch("POST", "/api/qualys/network-scans", token, form) as NetworkScanJob;
      showToast("Scan created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
      return r;
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function runScan(id: number) {
    setRunning(id);
    try {
      await apiFetch("POST", `/api/qualys/network-scans/${id}/run`, token);
      showToast("Scan completed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setRunning(null);
  }

  async function viewHosts(job: NetworkScanJob) {
    setSelected(job);
    try {
      const h = await apiFetch("GET", `/api/qualys/network-scans/${job.id}/hosts`, token) as NetworkHost[];
      setHosts(h);
    } catch { setHosts([]); }
  }

  if (selected) {
    return (
      <div>
        <div className="panel-header">
          <h3><button className="ghost small" onClick={() => setSelected(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} /></button> {selected.name} — Discovered Hosts</h3>
          <span className="muted" style={{ fontSize: 13 }}>{selected.hosts_discovered} hosts · {selected.open_ports_found} open ports</span>
        </div>
        <table className="data-table">
          <thead><tr><th>IP Address</th><th>Hostname</th><th>OS</th><th>Open Ports</th><th>Risk Score</th></tr></thead>
          <tbody>
            {hosts.map(h => (
              <tr key={h.id}>
                <td style={{ fontWeight: 600 }}>{h.ip_address}</td>
                <td className="muted">{h.hostname || "—"}</td>
                <td className="muted">{h.os_guess || "—"}</td>
                <td>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                    {h.open_ports.map(p => (
                      <span key={p.port} className={`pill ${p.port === 22 || p.port === 3389 || p.port === 445 ? "high" : "medium"}`} style={{ fontSize: 11 }}>
                        {p.port}/{p.protocol} {p.service}
                      </span>
                    ))}
                  </div>
                </td>
                <td>
                  <span className={`pill ${h.risk_score >= 60 ? "critical" : h.risk_score >= 30 ? "high" : "low"}`}>{h.risk_score.toFixed(0)}</span>
                </td>
              </tr>
            ))}
            {hosts.length === 0 && <tr><td colSpan={5} className="muted" style={{ textAlign: "center" }}>No hosts found.</td></tr>}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Network Scanner (nmap)</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Scan</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Scan name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" placeholder="Target (CIDR, hostname, range)" value={form.target} onChange={e => setForm(f => ({ ...f, target: e.target.value }))} />
            <select className="filter-select" value={form.scan_type} onChange={e => setForm(f => ({ ...f, scan_type: e.target.value }))}>
              <option value="portscan">Port Scan</option>
              <option value="service_detect">Service Detection</option>
              <option value="os_detect">OS Detection</option>
              <option value="full">Full Scan (-A)</option>
            </select>
            <input className="filter-select" placeholder="Ports" value={form.ports} onChange={e => setForm(f => ({ ...f, ports: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {jobs.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Name</th><th>Target</th><th>Type</th><th>Status</th><th>Hosts</th><th>Ports</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {jobs.data.map(j => (
              <tr key={j.id}>
                <td style={{ fontWeight: 600 }}><button className="ghost small" onClick={() => viewHosts(j)}>{j.name}</button></td>
                <td className="muted" style={{ maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis" }}>{j.target}</td>
                <td><span className="pill medium">{j.scan_type}</span></td>
                <td><span className={`pill ${j.status === "completed" ? "low" : j.status === "failed" ? "critical" : "medium"}`}>{j.status}</span></td>
                <td>{j.hosts_discovered}</td>
                <td>{j.open_ports_found}</td>
                <td className="muted">{fmtDate(j.created_at)}</td>
                <td>
                  {j.status !== "running" && <button className="ghost small" onClick={() => runScan(j.id)} disabled={running === j.id}><Play size={13} />{running === j.id ? "Running…" : "Run"}</button>}
                </td>
              </tr>
            ))}
            {jobs.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No network scans yet.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function DastTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const jobs = useApi<DastJob[]>("/api/qualys/dast-scans", [], token, refresh);
  const [selected, setSelected] = React.useState<DastJob | null>(null);
  const [findings, setFindings] = React.useState<DastFindingT[]>([]);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", target_url: "", template_tags: "cves,vulnerabilities", severity_filter: "critical,high,medium" });
  const [running, setRunning] = React.useState<number | null>(null);

  async function create() {
    try {
      await apiFetch("POST", "/api/qualys/dast-scans", token, form);
      showToast("DAST scan created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function runScan(id: number) {
    setRunning(id);
    try {
      await apiFetch("POST", `/api/qualys/dast-scans/${id}/run`, token);
      showToast("Scan completed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setRunning(null);
  }

  async function viewFindings(job: DastJob) {
    setSelected(job);
    try {
      const f = await apiFetch("GET", `/api/qualys/dast-scans/${job.id}/findings`, token) as DastFindingT[];
      setFindings(f);
    } catch { setFindings([]); }
  }

  if (selected) {
    return (
      <div>
        <div className="panel-header">
          <h3><button className="ghost small" onClick={() => setSelected(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} /></button> {selected.name} — DAST Findings</h3>
          <div style={{ display: "flex", gap: 12, fontSize: 13 }}>
            <span><span className="pill critical">{selected.critical_count}</span></span>
            <span><span className="pill high">{selected.high_count}</span></span>
            <span className="muted">total: {selected.findings_count}</span>
          </div>
        </div>
        <table className="data-table">
          <thead><tr><th>Severity</th><th>Name</th><th>Template ID</th><th>CVE</th><th>Matched URL</th><th>Status</th></tr></thead>
          <tbody>
            {findings.map(f => (
              <tr key={f.id}>
                <td><span className={`pill ${SEV_COLOR[f.severity] || "medium"}`}>{f.severity}</span></td>
                <td style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis" }} title={f.description || ""}>{f.name}</td>
                <td className="muted" style={{ fontSize: 12 }}>{f.template_id || "—"}</td>
                <td>{f.cve ? <span className="pill medium">{f.cve}</span> : <span className="muted">—</span>}</td>
                <td className="muted" style={{ maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", fontSize: 12 }}>{f.matched_url || "—"}</td>
                <td><span className={`pill ${f.status === "open" ? "high" : "low"}`}>{f.status}</span></td>
              </tr>
            ))}
            {findings.length === 0 && <tr><td colSpan={6} className="muted" style={{ textAlign: "center" }}>No findings.</td></tr>}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-header">
        <h3>DAST Scanner (Nuclei)</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Scan</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Scan name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" placeholder="Target URL (https://...)" value={form.target_url} onChange={e => setForm(f => ({ ...f, target_url: e.target.value }))} />
            <input className="filter-select" placeholder="Template tags (cves,vulnerabilities,...)" value={form.template_tags} onChange={e => setForm(f => ({ ...f, template_tags: e.target.value }))} />
            <input className="filter-select" placeholder="Severity filter (critical,high,medium)" value={form.severity_filter} onChange={e => setForm(f => ({ ...f, severity_filter: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {jobs.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Name</th><th>Target URL</th><th>Status</th><th>Critical</th><th>High</th><th>Total</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {jobs.data.map(j => (
              <tr key={j.id}>
                <td style={{ fontWeight: 600 }}><button className="ghost small" onClick={() => viewFindings(j)}>{j.name}</button></td>
                <td className="muted" style={{ maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", fontSize: 12 }}>{j.target_url}</td>
                <td><span className={`pill ${j.status === "completed" ? "low" : j.status === "failed" ? "critical" : "medium"}`}>{j.status}</span></td>
                <td><span className="pill critical">{j.critical_count}</span></td>
                <td><span className="pill high">{j.high_count}</span></td>
                <td>{j.findings_count}</td>
                <td className="muted">{fmtDate(j.created_at)}</td>
                <td>{j.status !== "running" && <button className="ghost small" onClick={() => runScan(j.id)} disabled={running === j.id}><Play size={13} />{running === j.id ? "Running…" : "Run"}</button>}</td>
              </tr>
            ))}
            {jobs.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No DAST scans yet.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function CspmTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [subtab, setSubtab] = React.useState<"findings" | "rules">("findings");
  const [provFilter, setProvFilter] = React.useState("");
  const [sevFilter, setSevFilter] = React.useState("");
  const path = `/api/qualys/cspm/findings${provFilter || sevFilter ? `?${provFilter ? `provider=${provFilter}` : ""}${provFilter && sevFilter ? "&" : ""}${sevFilter ? `severity=${sevFilter}` : ""}` : ""}`;
  const findings = useApi<CspmFindingT[]>(subtab === "findings" ? path : "", [], token, refresh);
  const rules = useApi<CspmRuleT[]>(subtab === "rules" ? "/api/qualys/cspm/rules" : "", [], token, refresh);
  const stats = useApi<{ open_findings: number; by_severity: Record<string, number>; by_provider: Record<string, number> }>("/api/qualys/cspm/stats", { open_findings: 0, by_severity: {}, by_provider: {} }, token, refresh);

  async function updateStatus(id: number, status: string) {
    try {
      await apiFetch("PATCH", `/api/qualys/cspm/findings/${id}`, token, { status });
      showToast("Updated", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header"><h3>Cloud Security Posture Management (CSPM)</h3></div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
        <div className="card" style={{ textAlign: "center" }}>
          <div style={{ fontSize: 28, fontWeight: 700, color: "var(--critical)" }}>{stats.data.by_severity?.critical || 0}</div>
          <div className="muted" style={{ fontSize: 12 }}>Critical</div>
        </div>
        <div className="card" style={{ textAlign: "center" }}>
          <div style={{ fontSize: 28, fontWeight: 700, color: "var(--high)" }}>{stats.data.by_severity?.high || 0}</div>
          <div className="muted" style={{ fontSize: 12 }}>High</div>
        </div>
        <div className="card" style={{ textAlign: "center" }}>
          <div style={{ fontSize: 28, fontWeight: 700 }}>{stats.data.by_provider?.aws || 0} <span className="muted" style={{ fontSize: 13 }}>AWS</span></div>
          <div style={{ fontSize: 11, color: "var(--muted)" }}>{stats.data.by_provider?.azure || 0} Azure · {stats.data.by_provider?.gcp || 0} GCP</div>
        </div>
        <div className="card" style={{ textAlign: "center" }}>
          <div style={{ fontSize: 28, fontWeight: 700 }}>{stats.data.open_findings}</div>
          <div className="muted" style={{ fontSize: 12 }}>Open Findings</div>
        </div>
      </div>
      <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
        <button className={`ghost small${subtab === "findings" ? " active" : ""}`} onClick={() => setSubtab("findings")}>Findings</button>
        <button className={`ghost small${subtab === "rules" ? " active" : ""}`} onClick={() => setSubtab("rules")}>Rules Library</button>
        <select className="filter-select" style={{ marginLeft: "auto" }} value={provFilter} onChange={e => setProvFilter(e.target.value)}>
          <option value="">All Providers</option>
          <option value="aws">AWS</option>
          <option value="azure">Azure</option>
          <option value="gcp">GCP</option>
        </select>
        <select className="filter-select" value={sevFilter} onChange={e => setSevFilter(e.target.value)}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
        </select>
        <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
      </div>
      {subtab === "findings" && (
        <table className="data-table">
          <thead><tr><th>Severity</th><th>Rule ID</th><th>Title</th><th>Provider</th><th>Account</th><th>Resource</th><th>Status</th></tr></thead>
          <tbody>
            {findings.data.map(f => (
              <tr key={f.id}>
                <td><span className={`pill ${SEV_COLOR[f.severity] || "medium"}`}>{f.severity}</span></td>
                <td style={{ fontSize: 12, fontFamily: "monospace" }}>{f.rule_id}</td>
                <td style={{ maxWidth: 260 }}>{f.title}</td>
                <td><span className="pill medium">{f.provider.toUpperCase()}</span></td>
                <td className="muted" style={{ fontSize: 12 }}>{f.account_id || "—"}</td>
                <td className="muted" style={{ maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", fontSize: 12 }}>{f.resource_id || "—"}</td>
                <td>
                  <select className="filter-select" style={{ padding: "2px 4px", fontSize: 12 }} value={f.status} onChange={e => updateStatus(f.id, e.target.value)}>
                    <option value="open">open</option>
                    <option value="resolved">resolved</option>
                    <option value="suppressed">suppressed</option>
                  </select>
                </td>
              </tr>
            ))}
            {!findings.loading && findings.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No CSPM findings. Ingest findings via API or cloud integrations.</td></tr>}
          </tbody>
        </table>
      )}
      {subtab === "rules" && (
        <table className="data-table">
          <thead><tr><th>Rule ID</th><th>Provider</th><th>Service</th><th>Title</th><th>Severity</th></tr></thead>
          <tbody>
            {rules.data.map(r => (
              <tr key={r.id}>
                <td style={{ fontFamily: "monospace", fontSize: 12 }}>{r.rule_id}</td>
                <td><span className="pill medium">{r.provider.toUpperCase()}</span></td>
                <td className="muted">{r.service}</td>
                <td style={{ maxWidth: 360 }}>{r.title}</td>
                <td><span className={`pill ${SEV_COLOR[r.severity] || "medium"}`}>{r.severity}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function ContainerScanTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const jobs = useApi<ContainerJob[]>("/api/qualys/container-scans", [], token, refresh);
  const [selected, setSelected] = React.useState<ContainerJob | null>(null);
  const [findings, setFindings] = React.useState<ContainerFindingT[]>([]);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ image: "", registry: "" });
  const [running, setRunning] = React.useState<number | null>(null);

  async function create() {
    try {
      await apiFetch("POST", "/api/qualys/container-scans", token, form);
      showToast("Scan queued", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function runScan(id: number) {
    setRunning(id);
    try {
      await apiFetch("POST", `/api/qualys/container-scans/${id}/run`, token);
      showToast("Scan completed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setRunning(null);
  }

  async function viewFindings(job: ContainerJob) {
    setSelected(job);
    try {
      const f = await apiFetch("GET", `/api/qualys/container-scans/${job.id}/findings`, token) as ContainerFindingT[];
      setFindings(f);
    } catch { setFindings([]); }
  }

  if (selected) {
    return (
      <div>
        <div className="panel-header">
          <div>
            <button className="ghost small" onClick={() => setSelected(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} /></button>
            <span style={{ fontWeight: 700, marginLeft: 8 }}>{selected.image}</span>
            {selected.os_name && <span className="muted" style={{ fontSize: 13, marginLeft: 12 }}>{selected.os_name}</span>}
          </div>
          <div style={{ display: "flex", gap: 10, fontSize: 13 }}>
            <span><span className="pill critical">{selected.critical_count}</span> critical</span>
            <span><span className="pill high">{selected.high_count}</span> high</span>
          </div>
        </div>
        <table className="data-table">
          <thead><tr><th>Severity</th><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed In</th><th>CVSS</th><th>Status</th></tr></thead>
          <tbody>
            {findings.map(f => (
              <tr key={f.id}>
                <td><span className={`pill ${SEV_COLOR[f.severity] || "medium"}`}>{f.severity}</span></td>
                <td style={{ fontFamily: "monospace", fontSize: 12 }}>{f.cve || "—"}</td>
                <td>{f.package_name}</td>
                <td className="muted" style={{ fontSize: 12 }}>{f.installed_version || "—"}</td>
                <td style={{ fontSize: 12, color: f.fixed_version ? "var(--low)" : "var(--muted)" }}>{f.fixed_version || "No fix"}</td>
                <td style={{ fontVariantNumeric: "tabular-nums" }}>{f.cvss?.toFixed(1) || "—"}</td>
                <td><span className={`pill ${f.status === "open" ? "high" : "low"}`}>{f.status}</span></td>
              </tr>
            ))}
            {findings.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No findings.</td></tr>}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Container Scanner (Trivy)</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Scan</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Image (e.g. nginx:1.25 or sha256:…)" value={form.image} onChange={e => setForm(f => ({ ...f, image: e.target.value }))} />
            <input className="filter-select" placeholder="Registry (optional)" value={form.registry} onChange={e => setForm(f => ({ ...f, registry: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Queue Scan</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {jobs.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Image</th><th>OS</th><th>Status</th><th>Critical</th><th>High</th><th>Total</th><th>Scanned</th><th></th></tr></thead>
          <tbody>
            {jobs.data.map(j => (
              <tr key={j.id}>
                <td style={{ fontWeight: 600 }}><button className="ghost small" onClick={() => viewFindings(j)}><Package size={13} />{j.image}</button></td>
                <td className="muted" style={{ fontSize: 12 }}>{j.os_name || "—"}</td>
                <td><span className={`pill ${j.status === "completed" ? "low" : j.status === "failed" ? "critical" : "medium"}`}>{j.status}</span></td>
                <td><span className="pill critical">{j.critical_count}</span></td>
                <td><span className="pill high">{j.high_count}</span></td>
                <td>{j.findings_count}</td>
                <td className="muted">{fmtDate(j.created_at)}</td>
                <td>{j.status !== "running" && <button className="ghost small" onClick={() => runScan(j.id)} disabled={running === j.id}><Play size={13} />{running === j.id ? "Running…" : "Run"}</button>}</td>
              </tr>
            ))}
            {jobs.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No container scans yet.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function SslCertTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const scans = useApi<CertScan[]>("/api/qualys/ssl-scans", [], token, refresh);
  const expiring = useApi<CertScan[]>("/api/qualys/ssl-scans/expiring?days=30", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ host: "", port: "443" });
  const [bulkForm, setBulkForm] = React.useState("");
  const [scanning, setScanning] = React.useState(false);
  const [selected, setSelected] = React.useState<CertScan | null>(null);

  async function scanSingle() {
    if (!form.host.trim()) return;
    setScanning(true);
    try {
      const r = await apiFetch("POST", "/api/qualys/ssl-scan", token, { host: form.host.trim(), port: parseInt(form.port) }) as CertScan;
      showToast(`${r.host}: ${r.grade || "?"} — ${r.days_until_expiry !== undefined ? r.days_until_expiry + "d until expiry" : ""}`, r.is_expired ? "error" : "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setScanning(false);
  }

  async function bulkScan() {
    const hosts = bulkForm.split(/[\n,]+/).map(s => s.trim()).filter(Boolean).map(h => ({ host: h, port: 443 }));
    if (!hosts.length) return;
    setScanning(true);
    try {
      const r = await apiFetch("POST", "/api/qualys/ssl-scan/bulk", token, { hosts }) as { scanned: number };
      showToast(`Scanned ${r.scanned} hosts`, "success");
      setBulkForm("");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setScanning(false);
  }

  const GRADE_COLOR: Record<string, string> = { "A+": "#22c55e", A: "#4ade80", B: "#facc15", C: "#fb923c", F: "#ef4444" };

  return (
    <div>
      <div className="panel-header"><h3>SSL / Certificate Scanner</h3><button className="ghost small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Scan Host</button></div>
      {expiring.data.length > 0 && (
        <div className="card" style={{ marginBottom: 16, borderLeft: "3px solid var(--high)", paddingLeft: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 6, color: "var(--high)" }}>{expiring.data.length} certificate{expiring.data.length !== 1 ? "s" : ""} expiring within 30 days</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {expiring.data.map(c => (
              <span key={c.id} className="pill high" style={{ fontSize: 12 }}>{c.host} ({c.days_until_expiry}d)</span>
            ))}
          </div>
        </div>
      )}
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 120px", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="hostname or IP" value={form.host} onChange={e => setForm(f => ({ ...f, host: e.target.value }))} onKeyDown={e => e.key === "Enter" && scanSingle()} />
            <input className="filter-select" placeholder="Port" type="number" value={form.port} onChange={e => setForm(f => ({ ...f, port: e.target.value }))} />
          </div>
          <button className="primary small" onClick={scanSingle} disabled={scanning}><Lock size={13} />{scanning ? "Scanning…" : "Scan"}</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
          <div style={{ marginTop: 12 }}>
            <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>Bulk Scan (one host per line)</div>
            <textarea className="filter-select" style={{ width: "100%", height: 80, resize: "vertical" }} placeholder={"example.com\napi.example.com:8443"} value={bulkForm} onChange={e => setBulkForm(e.target.value)} />
            <button className="ghost small" style={{ marginTop: 4 }} onClick={bulkScan} disabled={scanning}>{scanning ? "Scanning…" : "Bulk Scan"}</button>
          </div>
        </div>
      )}
      {selected && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 4 }}>{selected.host}:{selected.port}</div>
              <div style={{ fontSize: 13, color: "var(--muted)" }}>{selected.subject_cn} · {selected.issuer}</div>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span style={{ fontSize: 28, fontWeight: 800, color: GRADE_COLOR[selected.grade || "?"] || "#999" }}>{selected.grade || "?"}</span>
              <button className="ghost small" onClick={() => setSelected(null)}><X size={14} /></button>
            </div>
          </div>
          <div style={{ display: "flex", gap: 16, marginTop: 10, fontSize: 13 }}>
            <span>TLS: <strong>{selected.tls_version || "—"}</strong></span>
            <span>Expires: <strong style={{ color: (selected.days_until_expiry ?? 999) < 30 ? "var(--high)" : "inherit" }}>{selected.days_until_expiry !== undefined ? `${selected.days_until_expiry}d` : "—"}</strong></span>
            {selected.is_expired && <span className="pill critical">Expired</span>}
            {selected.is_self_signed && <span className="pill medium">Self-Signed</span>}
            {selected.has_weak_cipher && <span className="pill high">Weak Cipher</span>}
            {selected.has_old_tls && <span className="pill high">Old TLS</span>}
          </div>
          {selected.issues.length > 0 && (
            <ul style={{ margin: "8px 0 0", paddingLeft: 20, fontSize: 13, color: "var(--high)" }}>
              {selected.issues.map((issue, i) => <li key={i}>{issue}</li>)}
            </ul>
          )}
        </div>
      )}
      {scans.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Grade</th><th>Host</th><th>Subject CN</th><th>TLS</th><th>Expiry</th><th>Issues</th><th>Scanned</th></tr></thead>
          <tbody>
            {scans.data.map(r => (
              <tr key={r.id} onClick={() => setSelected(r)} style={{ cursor: "pointer" }}>
                <td><span style={{ fontWeight: 800, color: GRADE_COLOR[r.grade || "?"] || "#999" }}>{r.grade || "?"}</span></td>
                <td style={{ fontWeight: 600 }}>{r.host}:{r.port}</td>
                <td className="muted" style={{ fontSize: 12 }}>{r.subject_cn || "—"}</td>
                <td><span className={`pill ${r.has_old_tls ? "high" : "low"}`}>{r.tls_version || "—"}</span></td>
                <td style={{ color: (r.days_until_expiry ?? 999) < 14 ? "var(--critical)" : (r.days_until_expiry ?? 999) < 30 ? "var(--high)" : "inherit" }}>
                  {r.is_expired ? <span className="pill critical">Expired</span> : r.days_until_expiry !== undefined ? `${r.days_until_expiry}d` : "—"}
                </td>
                <td>{r.issues.length > 0 ? <span className="pill high">{r.issues.length} issue{r.issues.length !== 1 ? "s" : ""}</span> : <span className="pill low">Clean</span>}</td>
                <td className="muted">{fmtDate(r.scanned_at)}</td>
              </tr>
            ))}
            {scans.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No SSL scans yet. Enter a hostname above to start.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}
