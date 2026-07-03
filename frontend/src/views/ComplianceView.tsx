import React from "react";
import { Server, ShieldAlert, Play, Plus, Trash2, ChevronRight, RefreshCw, Download } from "lucide-react";
import { useApi, apiFetch, fmtDate, scoreColor, API_BASE } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { CisHost, CisAudit } from "../lib/types";

export function ComplianceView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"hosts" | "audits">("hosts");
  const [selectedAudit, setSelectedAudit] = React.useState<number | null>(null);
  const [refresh, setRefresh] = React.useState(0);
  const { toast, show, clear } = useToast();

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      {selectedAudit ? (
        <AuditDetailPanel auditId={selectedAudit} token={token} onBack={() => setSelectedAudit(null)} />
      ) : (
        <>
          <div className="tab-bar">
            <button className={tab === "hosts" ? "tab active" : "tab"} onClick={() => setTab("hosts")}><Server size={16} />Hosts</button>
            <button className={tab === "audits" ? "tab active" : "tab"} onClick={() => setTab("audits")}><ShieldAlert size={16} />Audit History</button>
          </div>
          {tab === "hosts" && <CisHostsPanel token={token} isAdmin={isAdmin} onAuditCreated={id => setSelectedAudit(id)} showToast={show} refresh={refresh} setRefresh={setRefresh} />}
          {tab === "audits" && <CisAuditHistoryPanel token={token} onSelect={id => setSelectedAudit(id)} refresh={refresh} />}
        </>
      )}
    </div>
  );
}

export function CisHostsPanel({ token, isAdmin, onAuditCreated, showToast, refresh, setRefresh }: {
  token: string; isAdmin: boolean; onAuditCreated: (id: number) => void;
  showToast: (msg: string, type?: "success" | "error" | "info") => void;
  refresh: number; setRefresh: React.Dispatch<React.SetStateAction<number>>;
}) {
  const hosts = useApi<CisHost[]>("/api/cis/hosts", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [editHost, setEditHost] = React.useState<CisHost | null>(null);
  const [running, setRunning] = React.useState<Set<number>>(new Set());

  async function triggerAudit(hostId: number) {
    try {
      setRunning(s => new Set(s).add(hostId));
      const r = await apiFetch("POST", `/api/cis/hosts/${hostId}/audit`, token, {}) as { audit_id: number };
      showToast("Audit started", "success");
      onAuditCreated(r.audit_id);
    } catch (e: unknown) {
      showToast(`Failed: ${e instanceof Error ? e.message : String(e)}`, "error");
    } finally {
      setRunning(s => { const n = new Set(s); n.delete(hostId); return n; });
    }
  }

  async function deleteHost(id: number, name: string) {
    if (!confirm(`Delete host "${name}"?`)) return;
    try {
      await apiFetch("DELETE", `/api/cis/hosts/${id}`, token);
      showToast("Host deleted", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) {
      showToast(`Failed: ${e instanceof Error ? e.message : String(e)}`, "error");
    }
  }

  if (showForm || editHost) {
    return (
      <CisHostForm
        token={token} host={editHost} allHosts={hosts.data}
        onSave={() => { setShowForm(false); setEditHost(null); setRefresh(v => v + 1); showToast("Host saved"); }}
        onCancel={() => { setShowForm(false); setEditHost(null); }}
      />
    );
  }

  return (
    <div className="panel">
      <div className="panel-title">
        <h2>CIS Target Hosts</h2>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(true)}><Plus size={15} />Add Host</button>}
      </div>
      {hosts.loading ? <p className="muted">Loading…</p> : hosts.data.length === 0 ? (
        <div className="empty-state"><ShieldAlert size={40} /><p>No hosts configured.</p>{isAdmin && <button className="primary" onClick={() => setShowForm(true)}><Plus size={15} />Add your first host</button>}</div>
      ) : (
        <div className="cis-host-list">
          {hosts.data.map(h => (
            <div className="cis-host-card" key={h.id}>
              <div className="cis-host-info">
                <strong>{h.name}</strong>
                <span className="muted">{h.hostname}:{h.port} · {h.username} · {h.os_type}</span>
                {h.description && <span className="muted small">{h.description}</span>}
              </div>
              <div className="cis-host-score">
                {h.last_score ? (
                  <span className="score-badge" style={{ color: scoreColor(h.last_score) }}>{h.last_score}%</span>
                ) : h.last_audit_status === "running" ? (
                  <span className="pill-running">Running…</span>
                ) : (
                  <span className="muted">No audit</span>
                )}
                {h.last_audit_status && (
                  <span className={`status-dot ${h.last_audit_status}`} title={h.last_audit_status} />
                )}
              </div>
              <div className="cis-host-actions">
                {isAdmin && (
                  <button className="primary small" onClick={() => triggerAudit(h.id)} disabled={running.has(h.id)}>
                    <Play size={14} />{running.has(h.id) ? "Running…" : "Run Audit"}
                  </button>
                )}
                {isAdmin && <button className="icon-btn" title="Edit" onClick={() => setEditHost(h)}>✏️</button>}
                {isAdmin && <button className="icon-btn danger" title="Delete" onClick={() => deleteHost(h.id, h.name)}><Trash2 size={14} /></button>}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function CisHostForm({ token, host, allHosts, onSave, onCancel }: {
  token: string; host: CisHost | null; allHosts: CisHost[]; onSave: () => void; onCancel: () => void;
}) {
  const [form, setForm] = React.useState({
    name: host?.name ?? "", hostname: host?.hostname ?? "", port: host?.port ?? 22,
    username: host?.username ?? "", password: "", os_type: host?.os_type ?? "amazon_linux_2",
    description: host?.description ?? "", notify_email: host?.notify_email ?? "",
    schedule_cron: host?.schedule_cron ?? "", schedule_enabled: host?.schedule_enabled ?? false,
    jump_host_id: host?.jump_host_id ?? "",
  });
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setForm(f => ({ ...f, [k]: e.target.type === "checkbox" ? (e.target as HTMLInputElement).checked : e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError(""); setSaving(true);
    try {
      const body: Record<string, unknown> = { ...form, port: Number(form.port), jump_host_id: form.jump_host_id ? Number(form.jump_host_id) : null };
      if (host && !body.password) delete body.password;
      if (host) {
        await apiFetch("PATCH", `/api/cis/hosts/${host.id}`, token, body);
      } else {
        await apiFetch("POST", "/api/cis/hosts", token, body);
      }
      onSave();
    } catch (ex: unknown) {
      setError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  }

  const otherHosts = allHosts.filter(h => h.id !== host?.id);

  return (
    <div className="panel form-panel">
      <div className="panel-title"><h2>{host ? "Edit Host" : "Add CIS Host"}</h2></div>
      <form onSubmit={submit} className="admin-form">
        <div className="form-row">
          <label>Display Name<input required value={form.name} onChange={set("name")} placeholder="prod-web-01" /></label>
          <label>Hostname / IP<input required value={form.hostname} onChange={set("hostname")} placeholder="10.0.1.5" /></label>
        </div>
        <div className="form-row">
          <label>SSH Port<input type="number" value={form.port} onChange={set("port")} /></label>
          <label>Username<input required value={form.username} onChange={set("username")} placeholder="ec2-user" /></label>
        </div>
        <label>SSH Password {host && "(leave blank to keep current)"}<input type="password" value={form.password} onChange={set("password")} placeholder={host ? "••••••••" : "required"} required={!host} /></label>
        <div className="form-row">
          <label>OS Type<select value={form.os_type} onChange={set("os_type")}>
            <option value="amazon_linux_2">Amazon Linux 2</option>
            <option value="amazon_linux_2023">Amazon Linux 2023</option>
            <option value="rhel">RHEL / Rocky / AlmaLinux</option>
            <option value="debian">Debian / Ubuntu</option>
          </select></label>
          <label>Jump Host (optional)<select value={form.jump_host_id} onChange={set("jump_host_id")}>
            <option value="">— None —</option>
            {otherHosts.map(h => <option key={h.id} value={h.id}>{h.name}</option>)}
          </select></label>
        </div>
        <label>Description<textarea value={form.description} onChange={set("description")} rows={2} /></label>
        <div className="form-row">
          <label>Notify Email (after audit)<input value={form.notify_email} onChange={set("notify_email")} placeholder="ops@example.com" /></label>
          <label>Schedule (cron)<input value={form.schedule_cron} onChange={set("schedule_cron")} placeholder="0 2 * * *" /></label>
        </div>
        <label className="checkbox-label"><input type="checkbox" checked={form.schedule_enabled} onChange={set("schedule_enabled")} />Enable scheduled audits</label>
        {error && <p className="form-error">{error}</p>}
        <div className="form-actions">
          <button type="submit" className="primary" disabled={saving}>{saving ? "Saving…" : "Save Host"}</button>
          <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
        </div>
      </form>
    </div>
  );
}

export function CisAuditHistoryPanel({ token, onSelect, refresh }: { token: string; onSelect: (id: number) => void; refresh: number }) {
  const audits = useApi<CisAudit[]>("/api/cis/audits?limit=50", [], token, refresh);
  return (
    <div className="panel">
      <div className="panel-title"><h2>Audit History</h2><span>{audits.data.length} records</span></div>
      {audits.loading ? <p className="muted">Loading…</p> : (
        <div className="cis-audit-list">
          {audits.data.map(a => (
            <div className="cis-audit-row" key={a.id} onClick={() => onSelect(a.id)} style={{ cursor: "pointer" }}>
              <div>
                <strong>{a.host_name}</strong>
                <span className="muted small">&nbsp;#{a.id} · {fmtDate(a.started_at)} · by {a.triggered_by}</span>
              </div>
              <div className="cis-audit-row-right">
                {a.status === "success" ? (
                  <span className="score-badge" style={{ color: scoreColor(a.score_pct) }}>{a.score_pct}%</span>
                ) : (
                  <span className={`pill ${a.status === "running" ? "running" : a.status === "failed" ? "critical" : "low"}`}>{a.status}</span>
                )}
                {a.status === "success" && (
                  <span className="muted small">{a.passed}/{a.total} passed</span>
                )}
                <ChevronRight size={16} className="muted" />
              </div>
            </div>
          ))}
          {audits.data.length === 0 && <p className="muted">No audits yet. Run an audit from the Hosts tab.</p>}
        </div>
      )}
    </div>
  );
}

export function AuditDetailPanel({ auditId, token, onBack }: { auditId: number; token: string; onBack: () => void }) {
  const [audit, setAudit] = React.useState<CisAudit | null>(null);
  const [logs, setLogs] = React.useState<string[]>([]);
  const [refresh, setRefresh] = React.useState(0);
  const logsRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    fetch(`${API_BASE}/api/cis/audits/${auditId}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(setAudit);
  }, [auditId, token, refresh]);

  React.useEffect(() => {
    if (!audit || audit.status !== "running") return;
    const es = new EventSource(`${API_BASE}/api/cis/audits/${auditId}/logs/stream?token=${token}`);
    es.onmessage = e => setLogs(prev => [...prev, e.data]);
    es.addEventListener("end", () => { es.close(); setRefresh(v => v + 1); });
    es.onerror = () => es.close();
    return () => es.close();
  }, [audit?.status, auditId, token]);

  React.useEffect(() => {
    if (logsRef.current) logsRef.current.scrollTop = logsRef.current.scrollHeight;
  }, [logs]);

  const results: { id: string; title: string; level: string; status: string; detail: string }[] = audit?.raw_json ? JSON.parse(audit.raw_json).results ?? [] : [];

  return (
    <div>
      <div className="panel-title" style={{ marginBottom: 16 }}>
        <button className="ghost small" onClick={onBack}>← Back</button>
        <h2>Audit #{auditId} {audit?.host_name && `— ${audit.host_name}`}</h2>
        <button className="icon-btn" onClick={() => setRefresh(v => v + 1)} title="Refresh"><RefreshCw size={14} /></button>
      </div>

      {!audit ? <p className="muted">Loading…</p> : (
        <>
          {/* Summary cards */}
          <div className="cis-summary-row" style={{ marginBottom: 18 }}>
            {[
              { label: "Status", value: audit.status, color: audit.status === "success" ? "#16a34a" : audit.status === "running" ? "#2563eb" : "#dc2626" },
              { label: "Score", value: audit.score_pct ? `${audit.score_pct}%` : "—", color: scoreColor(audit.score_pct) },
              { label: "Total", value: audit.total, color: "#1f2937" },
              { label: "Passed", value: audit.passed, color: "#16a34a" },
              { label: "Failed", value: audit.failed, color: "#dc2626" },
              { label: "Warnings", value: audit.warned, color: "#d97706" },
            ].map(({ label, value, color }) => (
              <div key={label} className="cis-stat"><span style={{ color }}>{value}</span><small>{label}</small></div>
            ))}
            {audit.status === "success" && (
              <>
                <a className="primary small" href={`${API_BASE}/api/cis/audits/${auditId}/report/html?token=${token}`} target="_blank" rel="noreferrer"><Download size={13} />HTML</a>
                <a className="primary small" href={`${API_BASE}/api/cis/audits/${auditId}/report/pdf?token=${token}`} target="_blank" rel="noreferrer"><Download size={13} />PDF</a>
              </>
            )}
          </div>

          {/* Live logs (while running) or stored logs */}
          {(audit.status === "running" || logs.length > 0 || audit.log_output) && (
            <div className="panel" style={{ marginBottom: 18 }}>
              <div className="panel-title"><h2>Audit Logs</h2>{audit.status === "running" && <span className="pill-running">Live</span>}</div>
              <div className="log-viewer" ref={logsRef}>
                {audit.status === "running"
                  ? logs.map((l, i) => <div key={i}>{l}</div>)
                  : (audit.log_output ?? "").split("\n").map((l, i) => <div key={i}>{l}</div>)
                }
              </div>
            </div>
          )}

          {/* Error */}
          {audit.status === "failed" && audit.error_message && (
            <div className="notice" style={{ marginBottom: 18 }}><strong>Error:</strong> {audit.error_message}</div>
          )}

          {/* Results table */}
          {results.length > 0 && (
            <div className="panel">
              <div className="panel-title"><h2>Check Results</h2><span>{results.length} checks</span></div>
              <div className="cis-results-table">
                <div className="cis-results-head">
                  <span>Status</span><span>ID</span><span>Title</span><span>Level</span><span>Detail</span>
                </div>
                {results.map(r => (
                  <div className={`cis-results-row cis-${r.status.toLowerCase()}`} key={r.id}>
                    <span><span className={`cis-badge ${r.status}`}>{r.status}</span></span>
                    <span className="mono">{r.id}</span>
                    <span>{r.title}</span>
                    <span>{r.level}</span>
                    <span className="muted small">{r.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
