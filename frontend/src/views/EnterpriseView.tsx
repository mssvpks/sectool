import React from "react";
import { CheckCheck, CheckCircle2, FlaskConical, Layers, MinusCircle, PauseCircle, Play, Plus, Puzzle, Radar, RefreshCw, Trash2, TrendingUp, XCircle } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { SLO, SyntheticCheck, PatchRecord, Playbook, PlaybookRun, DiscoveredHost } from "../lib/types";

// ── Enterprise View ───────────────────────────────────────────────────────────

export function EnterpriseView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"slos" | "synthetics" | "patches" | "playbooks" | "discovery">("slos");
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "slos" ? "active" : ""} onClick={() => setTab("slos")}><TrendingUp size={15} />SLOs</button>
        <button className={tab === "synthetics" ? "active" : ""} onClick={() => setTab("synthetics")}><FlaskConical size={15} />Synthetic Monitoring</button>
        <button className={tab === "patches" ? "active" : ""} onClick={() => setTab("patches")}><Layers size={15} />Patch Management</button>
        <button className={tab === "playbooks" ? "active" : ""} onClick={() => setTab("playbooks")}><Puzzle size={15} />Playbooks</button>
        <button className={tab === "discovery" ? "active" : ""} onClick={() => setTab("discovery")}><Radar size={15} />Asset Discovery</button>
      </div>
      {tab === "slos" && <SloTab token={token} isAdmin={isAdmin} />}
      {tab === "synthetics" && <SyntheticsTab token={token} isAdmin={isAdmin} />}
      {tab === "patches" && <PatchTab token={token} />}
      {tab === "playbooks" && <PlaybooksTab token={token} isAdmin={isAdmin} />}
      {tab === "discovery" && <AssetDiscoveryTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

export function SloTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const slos = useApi<SLO[]>("/api/slo/slos", [], token, refresh);
  const [form, setForm] = React.useState({ name: "", service_name: "", slo_type: "availability", target_percent: 99.9, window_days: 28 });

  const STATUS_ICON = { healthy: <CheckCircle2 size={16} color="#16a34a" />, warning: <MinusCircle size={16} color="#d97706" />, breached: <XCircle size={16} color="#dc2626" /> };

  async function create() {
    try {
      await apiFetch("POST", "/api/slo/slos", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "SLO created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function refresh_slo(id: number) {
    try {
      await apiFetch("POST", `/api/slo/slos/${id}/refresh`, token, {});
      setRefresh(v => v + 1);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New SLO</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Service<input value={form.service_name} onChange={e => setForm(f => ({ ...f, service_name: e.target.value }))} /></label>
            </div>
            <div className="form-row">
              <label>Type<select value={form.slo_type} onChange={e => setForm(f => ({ ...f, slo_type: e.target.value }))}>{["availability","latency","error_rate","custom"].map(t => <option key={t}>{t}</option>)}</select></label>
              <label>Target %<input type="number" step={0.01} value={form.target_percent} onChange={e => setForm(f => ({ ...f, target_percent: Number(e.target.value) }))} /></label>
              <label>Window (days)<input type="number" value={form.window_days} onChange={e => setForm(f => ({ ...f, window_days: Number(e.target.value) }))} /></label>
            </div>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="slo-grid">
        {slos.data.map(s => (
          <div key={s.id} className={`slo-card slo-${s.status}`}>
            <div className="slo-card-header">
              {STATUS_ICON[s.status as keyof typeof STATUS_ICON] ?? null}
              <span className="slo-name">{s.name}</span>
            </div>
            <div className="slo-service muted">{s.service_name}</div>
            <div className="slo-target">Target: <strong>{s.target_percent}%</strong> · {s.window_days}d window</div>
            {s.current_value !== null && s.current_value !== undefined && (
              <div className="slo-current">Current: <strong style={{ color: s.status === "healthy" ? "#16a34a" : s.status === "breached" ? "#dc2626" : "#d97706" }}>{typeof s.current_value === "number" ? s.current_value.toFixed(2) : s.current_value}%</strong></div>
            )}
            {s.error_budget_remaining !== null && s.error_budget_remaining !== undefined && (
              <div className="slo-budget muted" style={{ fontSize: 12 }}>Error budget: {s.error_budget_remaining > 0 ? `+${s.error_budget_remaining}` : s.error_budget_remaining} units</div>
            )}
            <button className="ghost" style={{ marginTop: 8, fontSize: 12 }} onClick={() => refresh_slo(s.id)}><RefreshCw size={12} />Refresh</button>
          </div>
        ))}
        {slos.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No SLOs defined yet.</p>}
      </div>
    </div>
  );
}

export function SyntheticsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const checks = useApi<SyntheticCheck[]>("/api/slo/synthetics", [], token, refresh);
  const [form, setForm] = React.useState({ name: "", check_type: "http", target_url: "", interval_minutes: 5, timeout_seconds: 10, expected_status: 200, keyword_match: "" });

  async function create() {
    try {
      await apiFetch("POST", "/api/slo/synthetics", token, { ...form, keyword_match: form.keyword_match || undefined });
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Check created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function runCheck(id: number) {
    try {
      await apiFetch("POST", `/api/slo/synthetics/${id}/run`, token, {});
      setToast({ msg: "Check queued", type: "success" });
      setTimeout(() => setRefresh(v => v + 1), 3000);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function toggleCheck(id: number, enabled: boolean) {
    try {
      await apiFetch("PATCH", `/api/slo/synthetics/${id}`, token, { enabled: !enabled });
      setRefresh(v => v + 1);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function deleteCheck(id: number) {
    if (!confirm("Delete this synthetic check?")) return;
    try {
      await apiFetch("DELETE", `/api/slo/synthetics/${id}`, token);
      setRefresh(v => v + 1); setToast({ msg: "Check deleted", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  const statusIcon = (s?: string) => ({ up: <CheckCircle2 size={16} color="#16a34a" />, down: <XCircle size={16} color="#dc2626" />, degraded: <MinusCircle size={16} color="#d97706" /> }[s ?? ""] ?? <MinusCircle size={16} color="#94a3b8" />);

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Check</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Type<select value={form.check_type} onChange={e => setForm(f => ({ ...f, check_type: e.target.value }))}>{["http","https","tcp","dns"].map(t => <option key={t}>{t}</option>)}</select></label>
            </div>
            <label>Target URL<input value={form.target_url} onChange={e => setForm(f => ({ ...f, target_url: e.target.value }))} placeholder="https://example.com/health" /></label>
            <div className="form-row">
              <label>Interval (min)<input type="number" value={form.interval_minutes} onChange={e => setForm(f => ({ ...f, interval_minutes: Number(e.target.value) }))} /></label>
              <label>Timeout (sec)<input type="number" value={form.timeout_seconds} onChange={e => setForm(f => ({ ...f, timeout_seconds: Number(e.target.value) }))} /></label>
              <label>Expected Status<input type="number" value={form.expected_status} onChange={e => setForm(f => ({ ...f, expected_status: Number(e.target.value) }))} /></label>
            </div>
            <label>Keyword Match (optional)<input value={form.keyword_match} onChange={e => setForm(f => ({ ...f, keyword_match: e.target.value }))} placeholder="healthy" /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Status</th><th>Name</th><th>URL</th><th>Interval</th><th>Latency</th><th>Last checked</th><th></th></tr></thead>
          <tbody>
            {checks.data.map(c => (
              <tr key={c.id} className="edr-proc-row" style={{ opacity: c.enabled ? 1 : 0.5 }}>
                <td>{statusIcon(c.last_status)}</td>
                <td style={{ fontWeight: 600 }}>{c.name}</td>
                <td className="muted" style={{ fontSize: 12, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis" }}>{c.target_url}</td>
                <td className="muted">{c.interval_minutes}m</td>
                <td>{c.last_latency_ms ? `${c.last_latency_ms}ms` : "—"}</td>
                <td className="muted">{c.last_checked_at ? fmtDate(c.last_checked_at) : "Never"}</td>
                <td style={{ display: "flex", gap: 4 }}>
                  <button className="ghost" onClick={() => runCheck(c.id)}><Play size={13} />Run</button>
                  {isAdmin && <button className="ghost" onClick={() => toggleCheck(c.id, c.enabled)}>{c.enabled ? <PauseCircle size={13} /> : <Play size={13} />}{c.enabled ? "Disable" : "Enable"}</button>}
                  {isAdmin && <button className="ghost" style={{ color: "#dc2626" }} onClick={() => deleteCheck(c.id)}><Trash2 size={13} /></button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {checks.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No synthetic checks. Add an HTTP check above.</p>}
      </div>
    </div>
  );
}

export function PatchTab({ token }: { token: string }) {
  const [refresh, setRefresh] = React.useState(0);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const patches = useApi<PatchRecord[]>("/api/enterprise/patches", [], token, refresh);
  const summary = useApi<{ by_status: Record<string, number>; by_priority: Record<string, number>; total: number } | null>("/api/enterprise/patches/summary", null, token, refresh);

  async function applyPatch(id: number) {
    try {
      await apiFetch("PATCH", `/api/enterprise/patches/${id}?status=Applied`, token, {});
      setRefresh(v => v + 1); setToast({ msg: "Patch marked as applied", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  const PRIORITY_COLOR: Record<string, string> = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
  const STATUS_COLOR: Record<string, string> = { Applied: "low", Pending: "medium", Scheduled: "amber", Deferred: "high" };

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      {summary.data && (
        <div className="obs-stats-row" style={{ gridTemplateColumns: "repeat(4, 1fr)", marginBottom: 16 }}>
          <div className="obs-stat-card"><span>Total Patches</span><strong>{summary.data.total}</strong></div>
          <div className="obs-stat-card"><span>Pending</span><strong style={{ color: "#d97706" }}>{summary.data.by_status["Pending"] ?? 0}</strong></div>
          <div className="obs-stat-card"><span>Applied</span><strong style={{ color: "#16a34a" }}>{summary.data.by_status["Applied"] ?? 0}</strong></div>
          <div className="obs-stat-card"><span>Critical Priority</span><strong style={{ color: "#dc2626" }}>{summary.data.by_priority["Critical"] ?? 0}</strong></div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Priority</th><th>Package</th><th>CVE</th><th>Installed</th><th>Patched</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {patches.data.map(p => (
              <tr key={p.id} className="edr-proc-row">
                <td><span className={`pill ${PRIORITY_COLOR[p.priority] ?? "medium"}`}>{p.priority}</span></td>
                <td style={{ fontWeight: 600 }}>{p.package_name}</td>
                <td><code style={{ fontSize: 12, color: "#dc2626" }}>{p.cve ?? "—"}</code></td>
                <td className="muted">{p.installed_version}</td>
                <td>{p.patched_version ?? "—"}</td>
                <td><span className={`pill ${STATUS_COLOR[p.status] ?? "medium"}`}>{p.status}</span></td>
                <td>{p.status === "Pending" && <button className="ghost" onClick={() => applyPatch(p.id)}><CheckCheck size={13} />Apply</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {patches.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No patch records. Patches are auto-generated from agent software inventory or can be added manually.</p>}
      </div>
    </div>
  );
}

export function PlaybooksTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const playbooks = useApi<Playbook[]>("/api/enterprise/playbooks", [], token, refresh);
  const [form, setForm] = React.useState({ name: "", description: "", trigger_type: "manual", steps: [{ title: "", description: "" }] });

  async function create() {
    try {
      await apiFetch("POST", "/api/enterprise/playbooks", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Playbook created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  function addStep() { setForm(f => ({ ...f, steps: [...f.steps, { title: "", description: "" }] })); }
  function setStep(i: number, k: "title" | "description", v: string) {
    setForm(f => { const steps = [...f.steps]; steps[i] = { ...steps[i], [k]: v }; return { ...f, steps }; });
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Playbook</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Trigger<select value={form.trigger_type} onChange={e => setForm(f => ({ ...f, trigger_type: e.target.value }))}>{["manual","alert","threat","finding"].map(t => <option key={t}>{t}</option>)}</select></label>
            </div>
            <label>Description<input value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} /></label>
            <h3 style={{ marginTop: 12 }}>Steps</h3>
            {form.steps.map((step, i) => (
              <div key={i} style={{ border: "1px solid #e2e8f0", borderRadius: 8, padding: 12, marginBottom: 8 }}>
                <label>Step {i + 1} Title<input value={step.title} onChange={e => setStep(i, "title", e.target.value)} /></label>
                <label>Description<textarea value={step.description} onChange={e => setStep(i, "description", e.target.value)} rows={2} /></label>
              </div>
            ))}
            <button className="ghost" onClick={addStep}><Plus size={13} />Add Step</button>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="playbook-grid">
        {playbooks.data.map(p => (
          <div key={p.id} className="playbook-card">
            <div className="playbook-header">
              <span className="playbook-name">{p.name}</span>
              <span className="pill low">{p.trigger_type}</span>
            </div>
            {p.description && <p className="muted" style={{ fontSize: 13, marginTop: 4 }}>{p.description}</p>}
            <div className="playbook-steps">
              {p.steps.map((step, i) => (
                <div key={i} className="playbook-step">
                  <span className="playbook-step-num">{i + 1}</span>
                  <span>{step.title}</span>
                </div>
              ))}
            </div>
            <PlaybookRunHistory token={token} playbookId={p.id} />
          </div>
        ))}
        {playbooks.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No playbooks yet.</p>}
      </div>
    </div>
  );
}

export function AssetDiscoveryTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [scanning, setScanning] = React.useState(false);
  const [scanId, setScanId] = React.useState<string | null>(null);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const hosts = useApi<DiscoveredHost[]>("/api/enterprise/discovery/hosts", [], token, refresh);
  const [form, setForm] = React.useState({ cidr: "192.168.1.0/24", ports: [22, 80, 443, 3389, 8080], timeout_ms: 500 });

  async function startScan() {
    setScanning(true);
    try {
      const r = await apiFetch("POST", "/api/enterprise/discovery/scan", token, form) as { scan_id: string; hosts: number };
      setScanId(r.scan_id);
      setToast({ msg: `Scan ${r.scan_id} started — scanning ${r.hosts} hosts`, type: "success" });
      setTimeout(() => { setRefresh(v => v + 1); setScanning(false); }, 8000);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); setScanning(false); }
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      {isAdmin && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="panel-title"><h2>Network Scan</h2></div>
          <div className="admin-form">
            <div className="form-row">
              <label>CIDR Range<input value={form.cidr} onChange={e => setForm(f => ({ ...f, cidr: e.target.value }))} placeholder="192.168.1.0/24" /></label>
              <label>Timeout (ms)<input type="number" value={form.timeout_ms} onChange={e => setForm(f => ({ ...f, timeout_ms: Number(e.target.value) }))} /></label>
            </div>
            <div className="form-actions">
              <button className="primary" disabled={scanning} onClick={startScan}><Radar size={15} />{scanning ? `Scanning… (${scanId ?? ""})` : "Start Scan"}</button>
              <button className="ghost" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={15} />Refresh</button>
            </div>
          </div>
        </div>
      )}
      <div className="panel">
        <div className="panel-title"><h2>Discovered Hosts</h2><span>{hosts.data.length} total</span></div>
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>IP Address</th><th>Hostname</th><th>Open Ports</th><th>OS Guess</th><th>Enrolled</th><th>Last Seen</th></tr></thead>
          <tbody>
            {hosts.data.map(h => (
              <tr key={h.id} className="edr-proc-row">
                <td style={{ fontFamily: "monospace", fontWeight: 600 }}>{h.ip_address}</td>
                <td>{h.hostname ?? "—"}</td>
                <td><code style={{ fontSize: 11 }}>{(h.open_ports ?? []).join(", ") || "—"}</code></td>
                <td className="muted">{h.os_guess ?? "Unknown"}</td>
                <td>{h.is_enrolled ? <span className="pill low">Enrolled</span> : <span className="pill medium">Not enrolled</span>}</td>
                <td className="muted">{fmtDate(h.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {hosts.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No discovered hosts. Run a scan above to populate this list.</p>}
      </div>
    </div>
  );
}

// ── Playbook Run History ──────────────────────────────────────────────────────

export function PlaybookRunHistory({ token, playbookId }: { token: string; playbookId: number }) {
  const [refresh, setRefresh] = React.useState(0);
  const runs = useApi<PlaybookRun[]>(`/api/enterprise/playbooks/${playbookId}/runs`, [], token, refresh);
  const { show, toast, clear } = useToast();

  async function runNow() {
    try {
      await apiFetch("POST", `/api/enterprise/playbooks/${playbookId}/run`, token, {});
      setRefresh(v => v + 1);
      show("Playbook executed", "success");
    } catch (e) { show((e as Error).message, "error"); }
  }

  return (
    <div style={{ marginTop: 12 }}>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
        <p style={{ fontWeight: 600, fontSize: 13, margin: 0 }}>Run History</p>
        <button className="primary small" onClick={runNow}><Play size={13} />Run Now</button>
      </div>
      {runs.data.length === 0 ? <p className="muted" style={{ fontSize: 12 }}>No runs yet.</p> : runs.data.map(r => (
        <div key={r.id} style={{ background: "var(--surface-2)", borderRadius: 6, padding: 10, marginBottom: 8 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
            <span style={{ fontWeight: 600, fontSize: 13 }}>Run #{r.id}</span>
            <span className={`pill ${r.status === "completed" ? "low" : r.status === "failed" ? "critical" : "medium"}`}>{r.status}</span>
          </div>
          <p style={{ fontSize: 11, color: "var(--muted)", margin: "2px 0" }}>By {r.started_by} · {fmtDate(r.started_at)}</p>
          {r.steps_result.map(s => (
            <div key={s.step} style={{ display: "flex", gap: 8, fontSize: 12, padding: "2px 0" }}>
              <CheckCircle2 size={12} style={{ color: "var(--green)", flexShrink: 0, marginTop: 1 }} />
              <span>{s.title}</span>
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}
