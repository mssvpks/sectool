import React from "react";
import { Crosshair, Globe, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { Toast } from "../lib/components";
import type { MitreCoverage, MitreTactic, ThreatFeed } from "../lib/types";

export function ThreatIntelView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"mitre" | "feeds">("mitre");
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "mitre" ? "active" : ""} onClick={() => setTab("mitre")}><Crosshair size={15} />MITRE ATT&CK</button>
        <button className={tab === "feeds" ? "active" : ""} onClick={() => setTab("feeds")}><Globe size={15} />Threat Feeds</button>
      </div>
      {tab === "mitre" && <MitreCoverageTab token={token} />}
      {tab === "feeds" && <ThreatFeedsTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

export function MitreCoverageTab({ token }: { token: string }) {
  const coverage = useApi<MitreCoverage | null>("/api/enterprise/mitre/coverage", null, token);
  const tactics = useApi<MitreTactic[]>("/api/enterprise/mitre/tactics", [], token);

  if (coverage.loading) return <p className="muted">Loading MITRE ATT&CK data…</p>;
  const d = coverage.data;
  if (!d) return <p className="muted">No data</p>;

  const TACTIC_NAMES: Record<string, string> = {};
  for (const t of tactics.data) TACTIC_NAMES[t.tactic_id] = t.name;

  return (
    <div>
      <div className="obs-stats-row" style={{ gridTemplateColumns: "repeat(3, 1fr)" }}>
        <div className="obs-stat-card"><span>Techniques Observed</span><strong style={{ color: d.techniques_observed > 0 ? "#dc2626" : "#16a34a" }}>{d.techniques_observed}</strong></div>
        <div className="obs-stat-card"><span>Total Techniques in DB</span><strong>{d.total_techniques}</strong></div>
        <div className="obs-stat-card"><span>Tactics with Hits</span><strong style={{ color: Object.keys(d.tactic_hit_counts).length > 0 ? "#dc2626" : "#16a34a" }}>{Object.keys(d.tactic_hit_counts).length}</strong></div>
      </div>

      {Object.keys(d.tactic_hit_counts).length > 0 && (
        <div className="panel" style={{ marginTop: 16, marginBottom: 16 }}>
          <div className="panel-title"><h2>Tactics with Activity</h2></div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
            {Object.entries(d.tactic_hit_counts).map(([tid, count]) => (
              <div key={tid} style={{ background: "#fee2e2", border: "1px solid #dc2626", borderRadius: 8, padding: "8px 16px", textAlign: "center" }}>
                <div style={{ fontWeight: 700, color: "#dc2626", fontSize: 13 }}>{TACTIC_NAMES[tid] ?? tid}</div>
                <div style={{ fontSize: 12, color: "#64748b" }}>{count} hit(s)</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-title"><h2>Technique Coverage Map</h2><span>{d.techniques_observed}/{d.total_techniques} observed</span></div>
        <div className="mitre-grid">
          {d.technique_coverage.filter(t => !t.is_subtechnique).map(tech => (
            <div key={tech.technique_id} className={`mitre-cell ${tech.hit_count > 0 ? "mitre-hit" : "mitre-clean"}`} title={tech.name}>
              <span className="mitre-id">{tech.technique_id}</span>
              <span className="mitre-name">{tech.name.length > 28 ? tech.name.slice(0, 26) + "…" : tech.name}</span>
              {tech.hit_count > 0 && <span className="mitre-count">{tech.hit_count}</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function ThreatFeedsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [syncing, setSyncing] = React.useState<number | null>(null);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const feeds = useApi<ThreatFeed[]>("/api/slo/feeds", [], token, refresh);
  const [form, setForm] = React.useState({ name: "", source_type: "manual", description: "", source_url: "" });

  async function create() {
    try {
      await apiFetch("POST", "/api/slo/feeds", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Feed created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function syncFeed(id: number) {
    setSyncing(id);
    try {
      await apiFetch("POST", `/api/slo/feeds/${id}/sync`, token, {});
      setToast({ msg: "Sync started — IOCs will be imported in the background", type: "success" });
      setTimeout(() => setRefresh(v => v + 1), 4000);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
    finally { setSyncing(null); }
  }

  async function deleteFeed(id: number) {
    if (!confirm("Delete this threat feed and its IOCs?")) return;
    try {
      await apiFetch("DELETE", `/api/slo/feeds/${id}`, token);
      setRefresh(v => v + 1); setToast({ msg: "Feed deleted", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Feed</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Type<select value={form.source_type} onChange={e => setForm(f => ({ ...f, source_type: e.target.value }))}>{["manual","stix","csv","taxii"].map(t => <option key={t}>{t}</option>)}</select></label>
            </div>
            <label>Source URL (optional)<input value={form.source_url} onChange={e => setForm(f => ({ ...f, source_url: e.target.value }))} placeholder="https://..." /></label>
            <label>Description<input value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Add</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Name</th><th>Type</th><th>Indicators</th><th>Last Sync</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {feeds.data.map(f => (
              <tr key={f.id} className="edr-proc-row">
                <td style={{ fontWeight: 600 }}>{f.name}</td>
                <td><span className="pill low">{f.source_type}</span></td>
                <td>{f.indicator_count.toLocaleString()}</td>
                <td className="muted">{f.last_sync_at ? fmtDate(f.last_sync_at) : "Never"}</td>
                <td><span className={`pill ${f.active ? "low" : "medium"}`}>{f.active ? "Active" : "Inactive"}</span></td>
                <td style={{ display: "flex", gap: 4 }}>
                  {f.source_url && <button className="ghost" disabled={syncing === f.id} onClick={() => syncFeed(f.id)}><RefreshCw size={13} />{syncing === f.id ? "Syncing…" : "Sync"}</button>}
                  {isAdmin && <button className="ghost" style={{ color: "#dc2626" }} onClick={() => deleteFeed(f.id)}><Trash2 size={13} /></button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {feeds.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No feeds. Add a threat intelligence feed above.</p>}
      </div>
    </div>
  );
}
