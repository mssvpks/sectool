import React from "react";
import { ShieldBan, Search, Users, Cpu, Gauge, Shield, AlertTriangle, Binary, RefreshCw, Plus, CheckCheck, X, Trash2, BarChart2 } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { useToast } from "../lib/components";
import type { CsOverview, YaraRuleT, YaraMatchT, AdEventT, IdentityStatsT, DcPolicyT, UsbEventT, ZtaScoreT, FirewallRuleT, FwChangeT, RansomwareT } from "../lib/types";

// ── CrowdStrike 100% View ─────────────────────────────────────────────────────

const CS_GRADE_COLOR: Record<string, string> = { A: "#22c55e", B: "#4ade80", C: "#facc15", D: "#fb923c", F: "#ef4444" };

export function CrowdStrikeView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"overview" | "yara" | "identity" | "usb" | "zta" | "firewall" | "ransomware" | "behavior">("overview");
  const { show } = useToast();
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "overview" ? "active" : ""} onClick={() => setTab("overview")}><ShieldBan size={15} />Overview</button>
        <button className={tab === "yara" ? "active" : ""} onClick={() => setTab("yara")}><Search size={15} />YARA Rules</button>
        <button className={tab === "identity" ? "active" : ""} onClick={() => setTab("identity")}><Users size={15} />Identity</button>
        <button className={tab === "usb" ? "active" : ""} onClick={() => setTab("usb")}><Cpu size={15} />Device Control</button>
        <button className={tab === "zta" ? "active" : ""} onClick={() => setTab("zta")}><Gauge size={15} />Zero Trust</button>
        <button className={tab === "firewall" ? "active" : ""} onClick={() => setTab("firewall")}><Shield size={15} />Firewall</button>
        <button className={tab === "ransomware" ? "active" : ""} onClick={() => setTab("ransomware")}><AlertTriangle size={15} />Ransomware</button>
        <button className={tab === "behavior" ? "active" : ""} onClick={() => setTab("behavior")}><Binary size={15} />Behavior Rules</button>
      </div>
      {tab === "overview" && <CsOverviewTab token={token} showToast={show} />}
      {tab === "yara" && <YaraTab token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "identity" && <IdentityTab token={token} showToast={show} />}
      {tab === "usb" && <DeviceControlTab token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "zta" && <ZtaTab token={token} showToast={show} />}
      {tab === "firewall" && <FirewallTab token={token} isAdmin={isAdmin} showToast={show} />}
      {tab === "ransomware" && <RansomwareTab token={token} showToast={show} />}
      {tab === "behavior" && <CsBehaviorTab token={token} isAdmin={isAdmin} showToast={show} />}
    </div>
  );
}

export function CsOverviewTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const ov = useApi<CsOverview>("/api/cs/overview", { yara_rules: 0, yara_matches_24h: 0, yara_unreviewed: 0, identity_risk_events_24h: 0, lockouts_24h: 0, usb_blocked_24h: 0, dc_policies: 0, firewall_rules: 0, ransomware_open: 0, low_zta_assets: 0, behavior_rules: 0 }, token, refresh);
  const cards = [
    { label: "YARA Rules (active)", value: ov.data.yara_rules, accent: "low" },
    { label: "YARA Matches 24h", value: ov.data.yara_matches_24h, accent: ov.data.yara_unreviewed > 0 ? "high" : "low" },
    { label: "Unreviewed Matches", value: ov.data.yara_unreviewed, accent: ov.data.yara_unreviewed > 0 ? "critical" : "low" },
    { label: "Identity Risk Events 24h", value: ov.data.identity_risk_events_24h, accent: ov.data.identity_risk_events_24h > 0 ? "high" : "low" },
    { label: "Account Lockouts 24h", value: ov.data.lockouts_24h, accent: ov.data.lockouts_24h > 0 ? "critical" : "low" },
    { label: "USB Blocked 24h", value: ov.data.usb_blocked_24h, accent: ov.data.usb_blocked_24h > 0 ? "medium" : "low" },
    { label: "DC Policies (active)", value: ov.data.dc_policies, accent: "low" },
    { label: "Firewall Rules (active)", value: ov.data.firewall_rules, accent: "low" },
    { label: "Ransomware Indicators", value: ov.data.ransomware_open, accent: ov.data.ransomware_open > 0 ? "critical" : "low" },
    { label: "Low ZTA Assets (<60)", value: ov.data.low_zta_assets, accent: ov.data.low_zta_assets > 0 ? "high" : "low" },
    { label: "Behavior Rules (active)", value: ov.data.behavior_rules, accent: "low" },
  ];
  return (
    <div>
      <div className="panel-header"><h3>CrowdStrike Platform Overview</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
        {cards.map(c => (
          <div key={c.label} className="card" style={{ textAlign: "center" }}>
            <div style={{ fontSize: 28, fontWeight: 700, color: `var(--${c.accent})` }}>{c.value}</div>
            <div className="muted" style={{ fontSize: 12 }}>{c.label}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function YaraTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [subtab, setSubtab] = React.useState<"rules" | "matches">("rules");
  const rules = useApi<YaraRuleT[]>("/api/cs/yara/rules", [], token, refresh);
  const matches = useApi<YaraMatchT[]>("/api/cs/yara/matches", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", description: "", rule_text: "", severity: "high", tags: "" });
  const [scanning, setScanning] = React.useState(false);
  const [scanForm, setScanForm] = React.useState({ file_path: "", content_b64: "" });

  async function createRule() {
    try {
      const r = await apiFetch("POST", "/api/cs/yara/rules", token, { ...form, tags: form.tags.split(",").map(s => s.trim()).filter(Boolean) }) as YaraRuleT & { compile_error?: string };
      if (r.compile_error) showToast(`Rule saved but compile warning: ${r.compile_error}`, "info");
      else showToast("Rule created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function toggleRule(r: YaraRuleT) {
    try {
      await apiFetch("PATCH", `/api/cs/yara/rules/${r.id}`, token, { enabled: !r.enabled });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function scanFim() {
    setScanning(true);
    try {
      const r = await apiFetch("POST", "/api/cs/yara/scan", token, scanForm) as { scanned_rules: number; matches_found: number };
      showToast(`Scanned ${r.scanned_rules} rules — ${r.matches_found} matches`, r.matches_found > 0 ? "error" : "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setScanning(false);
  }

  async function reviewMatch(id: number) {
    try {
      await apiFetch("PATCH", `/api/cs/yara/matches/${id}`, token, {});
      showToast("Marked reviewed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>YARA Rule Engine</h3>
        <div style={{ display: "flex", gap: 8 }}>
          <button className={`ghost small${subtab === "rules" ? " active" : ""}`} onClick={() => setSubtab("rules")}>Rules ({rules.data.length})</button>
          <button className={`ghost small${subtab === "matches" ? " active" : ""}`} onClick={() => setSubtab("matches")}>Matches ({matches.data.filter(m => !m.reviewed).length} unreviewed)</button>
          {isAdmin && subtab === "rules" && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Rule</button>}
        </div>
      </div>
      {showForm && subtab === "rules" && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Rule name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
              <option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
            </select>
            <input className="filter-select" placeholder="Tags (comma-separated)" value={form.tags} onChange={e => setForm(f => ({ ...f, tags: e.target.value }))} />
            <input className="filter-select" placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
          </div>
          <textarea className="filter-select" style={{ width: "100%", height: 160, fontFamily: "monospace", fontSize: 12, resize: "vertical" }}
            placeholder={`rule SuspiciousScript {\n  strings:\n    $s1 = "powershell -enc"\n    $s2 = "cmd.exe /c"\n  condition:\n    any of them\n}`}
            value={form.rule_text} onChange={e => setForm(f => ({ ...f, rule_text: e.target.value }))} />
          <div style={{ marginTop: 8 }}>
            <button className="primary small" onClick={createRule}>Save Rule</button>
            <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}
      {subtab === "rules" && (
        <div>
          <div className="card" style={{ marginBottom: 12, padding: "12px 16px" }}>
            <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>Quick Scan</div>
            <div style={{ display: "flex", gap: 8 }}>
              <input className="filter-select" style={{ flex: 1 }} placeholder="File path (e.g. /tmp/suspicious.sh)" value={scanForm.file_path} onChange={e => setScanForm(f => ({ ...f, file_path: e.target.value }))} />
              <button className="primary small" onClick={scanFim} disabled={scanning}><Search size={13} />{scanning ? "Scanning…" : "Scan"}</button>
            </div>
          </div>
          {rules.loading ? <p className="muted">Loading…</p> : (
            <table className="data-table">
              <thead><tr><th>Name</th><th>Severity</th><th>Tags</th><th>Compiled</th><th>Status</th><th></th></tr></thead>
              <tbody>
                {rules.data.map(r => (
                  <tr key={r.id}>
                    <td style={{ fontWeight: 600 }}>{r.name}</td>
                    <td><span className={`pill ${r.severity}`}>{r.severity}</span></td>
                    <td>{r.tags.map(t => <span key={t} className="pill medium" style={{ marginRight: 3, fontSize: 11 }}>{t}</span>)}</td>
                    <td><span className={`pill ${r.compiled_ok ? "low" : "critical"}`}>{r.compiled_ok ? "OK" : "Error"}</span></td>
                    <td><span className={`pill ${r.enabled ? "low" : "medium"}`}>{r.enabled ? "Enabled" : "Disabled"}</span></td>
                    <td><button className="ghost small" onClick={() => toggleRule(r)}>{r.enabled ? "Disable" : "Enable"}</button></td>
                  </tr>
                ))}
                {rules.data.length === 0 && <tr><td colSpan={6} className="muted" style={{ textAlign: "center" }}>No YARA rules yet.</td></tr>}
              </tbody>
            </table>
          )}
        </div>
      )}
      {subtab === "matches" && (
        <table className="data-table">
          <thead><tr><th>Severity</th><th>Rule</th><th>File Path</th><th>Matched Strings</th><th>Matched At</th><th>Status</th></tr></thead>
          <tbody>
            {matches.data.map(m => (
              <tr key={m.id} style={{ background: m.reviewed ? undefined : "color-mix(in srgb, var(--high) 5%, transparent)" }}>
                <td><span className={`pill ${m.severity}`}>{m.severity}</span></td>
                <td style={{ fontWeight: 600 }}>{m.rule_name}</td>
                <td className="muted" style={{ maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", fontSize: 12 }}>{m.file_path || "—"}</td>
                <td style={{ fontSize: 12 }}>{m.matched_strings.slice(0, 3).join(", ")}{m.matched_strings.length > 3 ? ` +${m.matched_strings.length - 3}` : ""}</td>
                <td className="muted">{fmtDate(m.matched_at)}</td>
                <td>{m.reviewed ? <span className="pill low">Reviewed</span> : <button className="ghost small" onClick={() => reviewMatch(m.id)}><CheckCheck size={13} />Review</button>}</td>
              </tr>
            ))}
            {matches.data.length === 0 && <tr><td colSpan={6} className="muted" style={{ textAlign: "center" }}>No YARA matches.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function IdentityTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [hoursBack, setHoursBack] = React.useState(24);
  const [riskOnly, setRiskOnly] = React.useState(false);
  const [evType, setEvType] = React.useState("");
  const stats = useApi<IdentityStatsT>(`/api/cs/identity/stats?hours_back=${hoursBack}`, { total_events: 0, risk_events: 0, failed_logons: 0, lockouts: 0, brute_force_suspects: [], top_source_ips: [] }, token, refresh);
  const evPath = `/api/cs/identity/events?hours_back=${hoursBack}${riskOnly ? "&risk_only=true" : ""}${evType ? `&event_type=${evType}` : ""}`;
  const events = useApi<AdEventT[]>(evPath, [], token, refresh);

  return (
    <div>
      <div className="panel-header"><h3>AD / Identity Monitoring</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
        <div className="card" style={{ textAlign: "center" }}><div style={{ fontSize: 26, fontWeight: 700 }}>{stats.data.total_events}</div><div className="muted" style={{ fontSize: 12 }}>Total Events</div></div>
        <div className="card" style={{ textAlign: "center" }}><div style={{ fontSize: 26, fontWeight: 700, color: "var(--high)" }}>{stats.data.risk_events}</div><div className="muted" style={{ fontSize: 12 }}>Risk Events</div></div>
        <div className="card" style={{ textAlign: "center" }}><div style={{ fontSize: 26, fontWeight: 700, color: "var(--medium)" }}>{stats.data.failed_logons}</div><div className="muted" style={{ fontSize: 12 }}>Failed Logons</div></div>
        <div className="card" style={{ textAlign: "center" }}><div style={{ fontSize: 26, fontWeight: 700, color: "var(--critical)" }}>{stats.data.lockouts}</div><div className="muted" style={{ fontSize: 12 }}>Lockouts</div></div>
      </div>
      {stats.data.brute_force_suspects.length > 0 && (
        <div className="card" style={{ marginBottom: 12, borderLeft: "3px solid var(--critical)" }}>
          <div style={{ fontWeight: 600, color: "var(--critical)", marginBottom: 6, fontSize: 13 }}>Brute Force Suspects (≥10 failed logons)</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {stats.data.brute_force_suspects.map(s => (
              <span key={s.username} className="pill critical" style={{ fontSize: 12 }}>{s.username}: {s.failed_count} failures</span>
            ))}
          </div>
        </div>
      )}
      <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
        <select className="filter-select" value={hoursBack} onChange={e => { setHoursBack(Number(e.target.value)); setRefresh(v => v + 1); }}>
          <option value={1}>Last 1h</option><option value={6}>Last 6h</option><option value={24}>Last 24h</option><option value={168}>Last 7d</option>
        </select>
        <select className="filter-select" value={evType} onChange={e => { setEvType(e.target.value); setRefresh(v => v + 1); }}>
          <option value="">All Types</option>
          {["logon","failed_logon","logoff","account_lockout","account_created","account_deleted","group_member_added","kerberos_tgt","kerberos_preauth_failed","directory_change"].map(t => <option key={t} value={t}>{t}</option>)}
        </select>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
          <input type="checkbox" checked={riskOnly} onChange={e => { setRiskOnly(e.target.checked); setRefresh(v => v + 1); }} />
          Risk only
        </label>
      </div>
      {events.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Severity</th><th>Event Type</th><th>Event ID</th><th>Username</th><th>Domain</th><th>Source IP</th><th>Logon Type</th><th>Time</th></tr></thead>
          <tbody>
            {events.data.map(e => (
              <tr key={e.id} style={{ background: e.risk_flag ? "color-mix(in srgb, var(--high) 5%, transparent)" : undefined }}>
                <td><span className={`pill ${e.severity === "critical" ? "critical" : e.severity === "high" ? "high" : e.severity === "medium" ? "medium" : "low"}`}>{e.severity}</span></td>
                <td style={{ fontWeight: e.risk_flag ? 700 : undefined }}>{e.event_type}{e.risk_flag && <span style={{ marginLeft: 6, fontSize: 10, color: "var(--critical)" }}>⚠</span>}</td>
                <td className="muted" style={{ fontFamily: "monospace" }}>{e.event_id}</td>
                <td>{e.username || "—"}</td>
                <td className="muted">{e.domain || "—"}</td>
                <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{e.source_ip || "—"}</td>
                <td className="muted">{e.logon_type !== undefined && e.logon_type !== null ? e.logon_type : "—"}</td>
                <td className="muted">{fmtDate(e.created_at)}</td>
              </tr>
            ))}
            {!events.loading && events.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No events. Ingest events via POST /api/cs/identity/events/ingest.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function DeviceControlTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [subtab, setSubtab] = React.useState<"policies" | "events">("policies");
  const policies = useApi<DcPolicyT[]>("/api/cs/device-control/policies", [], token, refresh);
  const events = useApi<UsbEventT[]>("/api/cs/device-control/events", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", action: "block", vendor_id: "", product_id: "", serial_number: "", device_class: "", description: "" });

  async function createPolicy() {
    try {
      await apiFetch("POST", "/api/cs/device-control/policies", token, form);
      showToast("Policy created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function togglePolicy(p: DcPolicyT) {
    try {
      await apiFetch("PATCH", `/api/cs/device-control/policies/${p.id}`, token, { enabled: !p.enabled });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  const blocked = events.data.filter(e => e.event_action === "blocked").length;

  return (
    <div>
      <div className="panel-header">
        <h3>Device Control (USB)</h3>
        <div style={{ display: "flex", gap: 8 }}>
          <button className={`ghost small${subtab === "policies" ? " active" : ""}`} onClick={() => setSubtab("policies")}>Policies ({policies.data.length})</button>
          <button className={`ghost small${subtab === "events" ? " active" : ""}`} onClick={() => setSubtab("events")}>Events {blocked > 0 && <span className="pill critical" style={{ marginLeft: 4 }}>{blocked} blocked</span>}</button>
          {isAdmin && subtab === "policies" && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Policy</button>}
        </div>
      </div>
      {showForm && subtab === "policies" && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Policy name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.action} onChange={e => setForm(f => ({ ...f, action: e.target.value }))}>
              <option value="block">Block</option><option value="allow">Allow</option><option value="monitor">Monitor</option>
            </select>
            <input className="filter-select" placeholder="Device class (MassStorage, HID, …)" value={form.device_class} onChange={e => setForm(f => ({ ...f, device_class: e.target.value }))} />
            <input className="filter-select" placeholder="Vendor ID (e.g. 0x0781)" value={form.vendor_id} onChange={e => setForm(f => ({ ...f, vendor_id: e.target.value }))} />
            <input className="filter-select" placeholder="Product ID" value={form.product_id} onChange={e => setForm(f => ({ ...f, product_id: e.target.value }))} />
            <input className="filter-select" placeholder="Serial number" value={form.serial_number} onChange={e => setForm(f => ({ ...f, serial_number: e.target.value }))} />
          </div>
          <button className="primary small" onClick={createPolicy}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {subtab === "policies" && (
        <table className="data-table">
          <thead><tr><th>Name</th><th>Action</th><th>VID</th><th>PID</th><th>Class</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {policies.data.map(p => (
              <tr key={p.id}>
                <td style={{ fontWeight: 600 }}>{p.name}</td>
                <td><span className={`pill ${p.action === "block" ? "critical" : p.action === "allow" ? "low" : "medium"}`}>{p.action}</span></td>
                <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{p.vendor_id || "*"}</td>
                <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{p.product_id || "*"}</td>
                <td className="muted">{p.device_class || "*"}</td>
                <td><span className={`pill ${p.enabled ? "low" : "medium"}`}>{p.enabled ? "Active" : "Disabled"}</span></td>
                <td>{isAdmin && <button className="ghost small" onClick={() => togglePolicy(p)}>{p.enabled ? "Disable" : "Enable"}</button>}</td>
              </tr>
            ))}
            {policies.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No policies. All USB devices are monitored.</td></tr>}
          </tbody>
        </table>
      )}
      {subtab === "events" && (
        <table className="data-table">
          <thead><tr><th>Action</th><th>Device</th><th>Vendor</th><th>Serial</th><th>Class</th><th>Policy</th><th>Time</th></tr></thead>
          <tbody>
            {events.data.map(e => (
              <tr key={e.id}>
                <td><span className={`pill ${e.event_action === "blocked" ? "critical" : e.event_action === "allowed" ? "low" : "medium"}`}>{e.event_action}</span></td>
                <td>{e.product_name || "Unknown Device"}</td>
                <td className="muted">{e.vendor_name || e.vendor_id || "—"}</td>
                <td className="muted" style={{ fontSize: 12, fontFamily: "monospace" }}>{e.serial_number || "—"}</td>
                <td className="muted">{e.device_class || "—"}</td>
                <td>{e.policy_action ? <span className={`pill ${e.policy_action === "block" ? "critical" : "low"}`}>{e.policy_action}</span> : <span className="muted">monitor</span>}</td>
                <td className="muted">{fmtDate(e.created_at)}</td>
              </tr>
            ))}
            {events.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No USB events.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function ZtaTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const scores = useApi<ZtaScoreT[]>("/api/cs/zta/scores", [], token, refresh);
  const [computing, setComputing] = React.useState(false);
  const [selected, setSelected] = React.useState<ZtaScoreT | null>(null);

  async function recompute() {
    setComputing(true);
    try {
      const r = await apiFetch("POST", "/api/cs/zta/compute", token, {}) as { computed: number };
      showToast(`Computed scores for ${r.computed} assets`, "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setComputing(false);
  }

  const SCORE_DIMS: [string, keyof ZtaScoreT][] = [
    ["Patch", "patch_score"], ["Auth", "auth_score"], ["Integrity", "integrity_score"],
    ["Agent", "agent_score"], ["FIM", "fim_score"], ["USB", "usb_score"], ["Firewall", "firewall_score"],
  ];

  return (
    <div>
      <div className="panel-header">
        <h3>Zero Trust Assessment</h3>
        <button className="primary small" onClick={recompute} disabled={computing}><RefreshCw size={14} />{computing ? "Computing…" : "Recompute All"}</button>
      </div>
      {selected && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
            <div>
              <span style={{ fontSize: 48, fontWeight: 800, color: CS_GRADE_COLOR[selected.grade] || "#999", lineHeight: 1 }}>{selected.grade}</span>
              <span style={{ fontSize: 22, fontWeight: 600, marginLeft: 12 }}>{selected.overall_score.toFixed(1)}/100</span>
            </div>
            <button className="ghost small" onClick={() => setSelected(null)}><X size={14} /></button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8 }}>
            {SCORE_DIMS.map(([label, key]) => {
              const val = selected[key] as number;
              return (
                <div key={label} style={{ textAlign: "center" }}>
                  <div style={{ fontSize: 18, fontWeight: 700, color: val >= 80 ? "var(--low)" : val >= 60 ? "var(--medium)" : "var(--critical)" }}>{val.toFixed(0)}</div>
                  <div className="muted" style={{ fontSize: 11 }}>{label}</div>
                </div>
              );
            })}
          </div>
          {Object.keys(selected.details).length > 0 && (
            <div style={{ marginTop: 10, display: "flex", flexWrap: "wrap", gap: 12, fontSize: 12, color: "var(--muted)" }}>
              {Object.entries(selected.details).map(([k, v]) => (
                <span key={k}>{k.replace(/_/g, " ")}: <strong>{v}</strong></span>
              ))}
            </div>
          )}
        </div>
      )}
      {scores.loading ? <p className="muted">Loading… (click Recompute All to generate scores)</p> : (
        <table className="data-table">
          <thead><tr><th>Grade</th><th>Score</th><th>Asset ID</th><th>Patch</th><th>Auth</th><th>Integrity</th><th>Agent</th><th>Last Computed</th></tr></thead>
          <tbody>
            {scores.data.map(s => (
              <tr key={s.id} onClick={() => setSelected(s)} style={{ cursor: "pointer" }}>
                <td><span style={{ fontWeight: 800, fontSize: 18, color: CS_GRADE_COLOR[s.grade] || "#999" }}>{s.grade}</span></td>
                <td>
                  <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                    <div style={{ width: 60, height: 6, background: "var(--border)", borderRadius: 3 }}>
                      <div style={{ width: `${s.overall_score}%`, height: "100%", background: s.overall_score >= 80 ? "var(--low)" : s.overall_score >= 60 ? "var(--medium)" : "var(--critical)", borderRadius: 3 }} />
                    </div>
                    <span style={{ fontVariantNumeric: "tabular-nums" }}>{s.overall_score.toFixed(1)}</span>
                  </div>
                </td>
                <td className="muted">{s.asset_id}</td>
                <td>{s.patch_score.toFixed(0)}</td>
                <td>{s.auth_score.toFixed(0)}</td>
                <td>{s.integrity_score.toFixed(0)}</td>
                <td><span className={`pill ${s.agent_score === 100 ? "low" : "critical"}`}>{s.agent_score === 100 ? "Online" : "Offline"}</span></td>
                <td className="muted">{fmtDate(s.computed_at)}</td>
              </tr>
            ))}
            {scores.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No scores yet. Click "Recompute All" to generate.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function FirewallTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [subtab, setSubtab] = React.useState<"rules" | "changes">("rules");
  const rules = useApi<FirewallRuleT[]>("/api/cs/firewall/rules", [], token, refresh);
  const changes = useApi<FwChangeT[]>("/api/cs/firewall/changes", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", direction: "inbound", protocol: "tcp", local_port: "", remote_ip: "", remote_port: "", action: "deny", priority: "100", platform: "all", description: "" });

  async function createRule() {
    try {
      await apiFetch("POST", "/api/cs/firewall/rules", token, { ...form, priority: parseInt(form.priority) });
      showToast("Rule created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function deleteRule(id: number) {
    if (!confirm("Delete this firewall rule?")) return;
    try {
      await apiFetch("DELETE", `/api/cs/firewall/rules/${id}`, token);
      showToast("Deleted", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Firewall Management</h3>
        <div style={{ display: "flex", gap: 8 }}>
          <button className={`ghost small${subtab === "rules" ? " active" : ""}`} onClick={() => setSubtab("rules")}>Rules ({rules.data.length})</button>
          <button className={`ghost small${subtab === "changes" ? " active" : ""}`} onClick={() => setSubtab("changes")}>Change Log</button>
          {isAdmin && subtab === "rules" && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Rule</button>}
        </div>
      </div>
      {showForm && subtab === "rules" && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Rule name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.direction} onChange={e => setForm(f => ({ ...f, direction: e.target.value }))}>
              <option value="inbound">Inbound</option><option value="outbound">Outbound</option><option value="both">Both</option>
            </select>
            <select className="filter-select" value={form.protocol} onChange={e => setForm(f => ({ ...f, protocol: e.target.value }))}>
              <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="any">Any</option>
            </select>
            <input className="filter-select" placeholder="Local port (* or 443 or 8000-9000)" value={form.local_port} onChange={e => setForm(f => ({ ...f, local_port: e.target.value }))} />
            <input className="filter-select" placeholder="Remote IP (* or 10.0.0.0/8)" value={form.remote_ip} onChange={e => setForm(f => ({ ...f, remote_ip: e.target.value }))} />
            <input className="filter-select" placeholder="Remote port" value={form.remote_port} onChange={e => setForm(f => ({ ...f, remote_port: e.target.value }))} />
            <select className="filter-select" value={form.action} onChange={e => setForm(f => ({ ...f, action: e.target.value }))}>
              <option value="deny">Deny</option><option value="allow">Allow</option><option value="log">Log</option>
            </select>
            <input className="filter-select" placeholder="Priority (lower = higher priority)" type="number" value={form.priority} onChange={e => setForm(f => ({ ...f, priority: e.target.value }))} />
            <select className="filter-select" value={form.platform} onChange={e => setForm(f => ({ ...f, platform: e.target.value }))}>
              <option value="all">All Platforms</option><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option>
            </select>
          </div>
          <button className="primary small" onClick={createRule}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {subtab === "rules" && (
        <table className="data-table">
          <thead><tr><th>Priority</th><th>Name</th><th>Direction</th><th>Protocol</th><th>Port</th><th>Remote IP</th><th>Action</th><th>Platform</th><th></th></tr></thead>
          <tbody>
            {rules.data.map(r => (
              <tr key={r.id}>
                <td style={{ fontVariantNumeric: "tabular-nums", fontWeight: 600 }}>{r.priority}</td>
                <td>{r.name}</td>
                <td><span className="pill medium">{r.direction}</span></td>
                <td className="muted">{r.protocol.toUpperCase()}</td>
                <td className="muted">{r.local_port || "*"}</td>
                <td className="muted" style={{ fontSize: 12 }}>{r.remote_ip || "*"}</td>
                <td><span className={`pill ${r.action === "deny" ? "critical" : r.action === "allow" ? "low" : "medium"}`}>{r.action}</span></td>
                <td className="muted">{r.platform}</td>
                <td>{isAdmin && <button className="ghost small" onClick={() => deleteRule(r.id)}><Trash2 size={13} /></button>}</td>
              </tr>
            ))}
            {rules.data.length === 0 && <tr><td colSpan={9} className="muted" style={{ textAlign: "center" }}>No firewall rules defined.</td></tr>}
          </tbody>
        </table>
      )}
      {subtab === "changes" && (
        <table className="data-table">
          <thead><tr><th>Change Type</th><th>Rule ID</th><th>Changed By</th><th>Time</th></tr></thead>
          <tbody>
            {changes.data.map(c => (
              <tr key={c.id}>
                <td><span className={`pill ${c.change_type === "deleted" ? "critical" : c.change_type === "created" ? "low" : "medium"}`}>{c.change_type}</span></td>
                <td className="muted">{c.rule_id || "—"}</td>
                <td>{c.changed_by}</td>
                <td className="muted">{fmtDate(c.created_at)}</td>
              </tr>
            ))}
            {changes.data.length === 0 && <tr><td colSpan={4} className="muted" style={{ textAlign: "center" }}>No change history.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function RansomwareTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const indicators = useApi<RansomwareT[]>("/api/cs/ransomware/indicators", [], token, refresh);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [entropyInput, setEntropyInput] = React.useState("");
  const [entropyResult, setEntropyResult] = React.useState<{ entropy_score: number; suspicious: boolean; interpretation: string } | null>(null);

  async function runAnalysis() {
    setAnalyzing(true);
    try {
      const r = await apiFetch("POST", "/api/cs/ransomware/analyze", token, { hours_back: 24 }) as { fim_events_analyzed: number; new_indicators: number };
      showToast(`Analyzed ${r.fim_events_analyzed} FIM events — ${r.new_indicators} new indicators`, r.new_indicators > 0 ? "error" : "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
    setAnalyzing(false);
  }

  async function checkEntropy() {
    if (!entropyInput.trim()) return;
    try {
      const encoded = btoa(entropyInput);
      const r = await apiFetch("POST", "/api/cs/ransomware/entropy", token, { content_b64: encoded }) as typeof entropyResult;
      setEntropyResult(r);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function updateIndicator(id: number, status: string) {
    try {
      await apiFetch("PATCH", `/api/cs/ransomware/indicators/${id}`, token, { status });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  const openCount = indicators.data.filter(i => i.status === "open").length;

  return (
    <div>
      <div className="panel-header">
        <h3>Ransomware Detection</h3>
        <button className="primary small" onClick={runAnalysis} disabled={analyzing}><AlertTriangle size={14} />{analyzing ? "Analyzing…" : "Analyze FIM Events"}</button>
      </div>
      {openCount > 0 && (
        <div className="card" style={{ marginBottom: 12, borderLeft: "3px solid var(--critical)", paddingLeft: 12 }}>
          <div style={{ fontWeight: 700, color: "var(--critical)", fontSize: 14 }}>{openCount} open ransomware indicator{openCount !== 1 ? "s" : ""} detected</div>
        </div>
      )}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>Shannon Entropy Calculator</div>
        <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
          <textarea className="filter-select" style={{ flex: 1, height: 60, resize: "vertical", fontFamily: "monospace", fontSize: 12 }} placeholder="Paste file content or text to check entropy…" value={entropyInput} onChange={e => setEntropyInput(e.target.value)} />
          <button className="primary small" style={{ alignSelf: "flex-end" }} onClick={checkEntropy}><BarChart2 size={13} />Check</button>
        </div>
        {entropyResult && (
          <div style={{ display: "flex", gap: 16, alignItems: "center", fontSize: 13 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <div style={{ width: 120, height: 8, background: "var(--border)", borderRadius: 4 }}>
                <div style={{ width: `${(entropyResult.entropy_score / 8) * 100}%`, height: "100%", background: entropyResult.suspicious ? "var(--critical)" : "var(--low)", borderRadius: 4 }} />
              </div>
              <strong>{entropyResult.entropy_score.toFixed(3)}/8</strong>
            </div>
            <span style={{ color: entropyResult.suspicious ? "var(--critical)" : "var(--low)" }}>{entropyResult.interpretation}</span>
          </div>
        )}
      </div>
      {indicators.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Confidence</th><th>Type</th><th>File Path</th><th>Entropy</th><th>Extension</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {indicators.data.map(i => (
              <tr key={i.id} style={{ background: i.status === "open" && i.confidence === "high" ? "color-mix(in srgb, var(--critical) 5%, transparent)" : undefined }}>
                <td><span className={`pill ${i.confidence === "high" ? "critical" : i.confidence === "medium" ? "high" : "medium"}`}>{i.confidence}</span></td>
                <td style={{ fontWeight: 600, fontSize: 13 }}>{i.indicator_type.replace(/_/g, " ")}</td>
                <td className="muted" style={{ maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", fontSize: 12 }}>{i.file_path || "—"}</td>
                <td>{i.entropy_score !== undefined && i.entropy_score !== null ? <span style={{ color: (i.entropy_score ?? 0) >= 7.2 ? "var(--critical)" : "inherit", fontVariantNumeric: "tabular-nums" }}>{(i.entropy_score ?? 0).toFixed(3)}</span> : <span className="muted">—</span>}</td>
                <td>{i.extension_changed ? <span className="pill high">{i.original_extension || "?"} → {i.new_extension || "?"}</span> : <span className="muted">—</span>}</td>
                <td><span className={`pill ${i.status === "open" ? "high" : i.status === "false_positive" ? "low" : "medium"}`}>{i.status}</span></td>
                <td>
                  {i.status === "open" && (
                    <select className="filter-select" style={{ padding: "2px 4px", fontSize: 12 }} defaultValue="" onChange={e => { if (e.target.value) updateIndicator(i.id, e.target.value); }}>
                      <option value="">Action…</option>
                      <option value="reviewed">Mark Reviewed</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  )}
                </td>
              </tr>
            ))}
            {!indicators.loading && indicators.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No ransomware indicators. Click "Analyze FIM Events" to scan.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function CsBehaviorTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [subtab, setSubtab] = React.useState<"rules" | "events">("rules");
  const rules = useApi<ReturnType<typeof Object.assign>[]>("/api/cs/behavior/rules", [], token, refresh);
  const events = useApi<ReturnType<typeof Object.assign>[]>("/api/cs/behavior/events", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", description: "", rule_type: "process", severity: "High", mitre_technique: "" });

  async function createRule() {
    try {
      await apiFetch("POST", "/api/cs/behavior/rules", token, { ...form, conditions: [] });
      showToast("Rule created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  async function reviewEvent(id: number) {
    try {
      await apiFetch("PATCH", `/api/cs/behavior/events/${id}/review`, token, {});
      showToast("Reviewed", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Behavioral Detection</h3>
        <div style={{ display: "flex", gap: 8 }}>
          <button className={`ghost small${subtab === "rules" ? " active" : ""}`} onClick={() => setSubtab("rules")}>Rules ({rules.data.length})</button>
          <button className={`ghost small${subtab === "events" ? " active" : ""}`} onClick={() => setSubtab("events")}>Events ({events.data.filter((e: Record<string, unknown>) => !e.reviewed).length} unreviewed)</button>
          {isAdmin && subtab === "rules" && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Rule</button>}
        </div>
      </div>
      {showForm && subtab === "rules" && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Rule name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.rule_type} onChange={e => setForm(f => ({ ...f, rule_type: e.target.value }))}>
              <option value="process">Process</option><option value="network">Network</option><option value="file">File</option><option value="composite">Composite</option>
            </select>
            <select className="filter-select" value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
              <option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option>
            </select>
            <input className="filter-select" placeholder="MITRE Technique (e.g. T1059.001)" value={form.mitre_technique} onChange={e => setForm(f => ({ ...f, mitre_technique: e.target.value }))} />
            <input className="filter-select" style={{ gridColumn: "1/-1" }} placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
          </div>
          <button className="primary small" onClick={createRule}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {subtab === "rules" && (
        <table className="data-table">
          <thead><tr><th>Name</th><th>Type</th><th>Severity</th><th>MITRE</th><th>Status</th></tr></thead>
          <tbody>
            {rules.data.map((r: Record<string, unknown>) => (
              <tr key={r.id as number}>
                <td style={{ fontWeight: 600 }}>{r.name as string}</td>
                <td><span className="pill medium">{r.rule_type as string}</span></td>
                <td><span className={`pill ${(r.severity as string).toLowerCase()}`}>{r.severity as string}</span></td>
                <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{(r.mitre_technique as string) || "—"}</td>
                <td><span className={`pill ${r.enabled ? "low" : "medium"}`}>{r.enabled ? "Active" : "Disabled"}</span></td>
              </tr>
            ))}
            {rules.data.length === 0 && <tr><td colSpan={5} className="muted" style={{ textAlign: "center" }}>No behavior rules.</td></tr>}
          </tbody>
        </table>
      )}
      {subtab === "events" && (
        <table className="data-table">
          <thead><tr><th>Severity</th><th>Rule</th><th>Type</th><th>MITRE</th><th>Asset</th><th>Time</th><th></th></tr></thead>
          <tbody>
            {events.data.map((e: Record<string, unknown>) => (
              <tr key={e.id as number} style={{ background: !e.reviewed ? "color-mix(in srgb, var(--high) 5%, transparent)" : undefined }}>
                <td><span className={`pill ${(e.severity as string).toLowerCase()}`}>{e.severity as string}</span></td>
                <td style={{ fontWeight: 600 }}>{e.rule_name as string}</td>
                <td className="muted">{e.event_type as string}</td>
                <td className="muted" style={{ fontFamily: "monospace", fontSize: 12 }}>{(e.mitre_technique as string) || "—"}</td>
                <td className="muted">{(e.asset_id as number) || "—"}</td>
                <td className="muted">{fmtDate(e.created_at as string)}</td>
                <td>{!e.reviewed && <button className="ghost small" onClick={() => reviewEvent(e.id as number)}><CheckCheck size={13} />Review</button>}</td>
              </tr>
            ))}
            {events.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No behavior events.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}
