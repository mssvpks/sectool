import React from "react";
import ReactDOM from "react-dom/client";
import {
  Boxes, Bug, ClipboardList, Gauge,
  FileBarChart, KeyRound, Lock, Radar, Search, Settings, ShieldCheck,
  ShieldAlert, Siren, TerminalSquare, Scale, Layers, Target, ScanLine,
  Activity, Bell, Share2, ShieldBan, Building2,
} from "lucide-react";
import "./styles.css";

// ── Shared lib ────────────────────────────────────────────────────────────────
import { API_BASE, useApi, apiFetch, timeLabel } from "./lib/api";
import { Toast, useToast } from "./lib/components";
import type {
  AuthResponse, Overview, Asset, Finding, Alert, Telemetry, Software,
  EnrollmentKey, Rule, Incident, Report, SearchResults, WsNotification,
} from "./lib/types";

// ── Views ─────────────────────────────────────────────────────────────────────
import { CommandCenter } from "./views/CommandView";
import { AssetPanel } from "./views/AssetsView";
import { EndpointView } from "./views/EdrView";
import { VulnerabilityView } from "./views/VulnerabilityView";
import { AlertPanel } from "./lib/components";
import { RulesPanel, ReportsPanel } from "./views/IncidentView";
import { ObservabilityView } from "./views/ObservabilityView";
import { GrcView } from "./views/GrcView";
import { IncidentsView } from "./views/IncidentView";
import { EnterpriseView } from "./views/EnterpriseView";
import { ThreatIntelView } from "./views/ThreatIntelView";
import { ComplianceView } from "./views/ComplianceView";
import { AdministrationView } from "./views/AdministrationView";
import { MultiOrgView } from "./views/MultiOrgView";
import { ScannerView } from "./views/ScannerView";
import { ApmView } from "./views/ApmView";
import { OnCallView } from "./views/OnCallView";
import { ThreatGraphView } from "./views/ThreatGraphView";
import { CrowdStrikeView } from "./views/CrowdStrikeView";

// ── Login ─────────────────────────────────────────────────────────────────────

function Login({ onLogin }: { onLogin: (auth: AuthResponse) => void }) {
  const [email, setEmail] = React.useState("admin@sectool.local");
  const [password, setPassword] = React.useState("ChangeMe123!");
  const [error, setError] = React.useState("");
  const [step, setStep] = React.useState<"password" | "mfa">("password");
  const [tempToken, setTempToken] = React.useState("");
  const [mfaCode, setMfaCode] = React.useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError("");
    try {
      const r = await fetch(`${API_BASE}/api/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
      if (r.status === 200) {
        const data = await r.json();
        if (data.mfa_required) {
          setTempToken(data.temp_token);
          setStep("mfa");
        } else {
          onLogin(data);
        }
      } else { throw new Error("Login failed"); }
    } catch (err) { setError(err instanceof Error ? err.message : "Login failed"); }
  }

  async function submitMfa(e: React.FormEvent) {
    e.preventDefault(); setError("");
    try {
      const r = await fetch(`${API_BASE}/api/auth/login-mfa`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ temp_token: tempToken, code: mfaCode }) });
      if (!r.ok) throw new Error("Invalid MFA code");
      onLogin(await r.json());
    } catch (err) { setError(err instanceof Error ? err.message : "MFA failed"); }
  }

  async function ssoLogin() {
    try {
      const r = await fetch(`${API_BASE}/api/auth/oidc/redirect`);
      if (!r.ok) throw new Error("SSO not configured");
      const { redirect_url } = await r.json();
      window.location.href = redirect_url;
    } catch (err) { setError(err instanceof Error ? err.message : "SSO failed"); }
  }

  return (
    <div className="login-wrap">
      <form className="login-box" onSubmit={step === "password" ? submit : submitMfa}>
        <h1><ShieldCheck size={22} />SecTool</h1>
        <p>SECURITY OPERATIONS PLATFORM · AUTHORIZED ACCESS ONLY</p>
        <div className="admin-form">
          {step === "password" ? (
            <>
              <label>Operator ID<input value={email} onChange={e => setEmail(e.target.value)} placeholder="user@organization.local" /></label>
              <label>Passphrase<input type="password" value={password} onChange={e => setPassword(e.target.value)} /></label>
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "0 0 4px", fontFamily: "monospace" }}>Local account or LDAP/AD credentials accepted</p>
              {error && <p style={{ color: "var(--red)", fontFamily: "'Courier New', monospace", fontSize: 11, margin: 0 }}>⚠ {error}</p>}
              <button className="primary" style={{ marginTop: 8, justifyContent: "center" }}><Lock size={15} />Authenticate</button>
              <button type="button" className="ghost" style={{ marginTop: 4, justifyContent: "center" }} onClick={ssoLogin}><KeyRound size={15} />SSO Login</button>
            </>
          ) : (
            <>
              <p style={{ fontSize: 12, margin: "0 0 8px", color: "var(--muted)" }}>Enter the 6-digit code from your authenticator app</p>
              <label>MFA Code<input value={mfaCode} onChange={e => setMfaCode(e.target.value)} placeholder="000000" maxLength={6} autoFocus /></label>
              {error && <p style={{ color: "var(--red)", fontFamily: "'Courier New', monospace", fontSize: 11, margin: 0 }}>⚠ {error}</p>}
              <button className="primary" style={{ marginTop: 8, justifyContent: "center" }}><Lock size={15} />Verify Code</button>
              <button type="button" className="ghost" onClick={() => { setStep("password"); setError(""); }}>← Back</button>
            </>
          )}
        </div>
      </form>
    </div>
  );
}

// ── Main App ──────────────────────────────────────────────────────────────────

function App() {
  const [auth, setAuth] = React.useState<AuthResponse | null>(() => {
    const s = localStorage.getItem("sectool_auth");
    return s ? JSON.parse(s) : null;
  });
  const [view, setView] = React.useState("Command");
  const [refresh, setRefresh] = React.useState(0);
  const token = auth?.access_token ?? "";
  const isAdmin = auth?.user.role === "Admin" || auth?.user.role === "Superadmin";
  const isSuperadmin = auth?.user.role === "Superadmin";

  const overview = useApi<Overview>("/api/overview", { total_assets: 0, online_agents: 0, critical_findings: 0, open_alerts: 0, avg_cpu: 0, avg_memory: 0, software_packages: 0, open_incidents: 0 }, token, refresh);
  const assets = useApi<Asset[]>("/api/assets", [], token, refresh);
  const findings = useApi<Finding[]>("/api/findings", [], token, refresh);
  const alerts = useApi<Alert[]>("/api/alerts", [], token, refresh);
  const telemetry = useApi<Telemetry[]>("/api/telemetry?limit=30", [], token, refresh);
  const software = useApi<Software[]>("/api/software", [], token, refresh);
  const keys = useApi<EnrollmentKey[]>("/api/enrollment-keys", [], token, refresh);
  const rules = useApi<Rule[]>("/api/rules", [], token, refresh);
  const incidents = useApi<Incident[]>("/api/incidents", [], token, refresh);
  const report = useApi<Report>("/api/reports/summary", { top_risks: [], asset_count_by_criticality: {}, alert_count_by_severity: {}, finding_count_by_severity: {} }, token, refresh);

  if (!auth) return <Login onLogin={a => { localStorage.setItem("sectool_auth", JSON.stringify(a)); setAuth(a); }} />;

  const chartData = [...telemetry.data].reverse().map(p => ({ time: timeLabel(p.captured_at), cpu: p.cpu_percent, memory: p.memory_percent, disk: p.disk_percent }));
  const hasApiError = overview.error || assets.error;

  async function runMatch() { await apiFetch("POST", "/api/vulnerabilities/match", token, {}); setRefresh(v => v + 1); }
  async function createKey() {
    const k = await apiFetch("POST", "/api/enrollment-keys", token, { name: `Enrollment ${new Date().toLocaleTimeString()}` }) as EnrollmentKey;
    alert(`New agent token:\n${k.token}`);
    setRefresh(v => v + 1);
  }

  const [searchQuery, setSearchQuery] = React.useState("");
  const [searchOpen, setSearchOpen] = React.useState(false);
  const [searchResults, setSearchResults] = React.useState<SearchResults | null>(null);
  const [searching, setSearching] = React.useState(false);
  const [wsNotif, setWsNotif] = React.useState<WsNotification | null>(null);
  const { toast: wsToast, show: showWsToast, clear: clearWsToast } = useToast();

  React.useEffect(() => {
    if (!auth?.user?.organization_id || !token) return;
    const wsBase = API_BASE.replace(/^http/, "ws");
    let ws: WebSocket;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let backoff = 1000;
    let dead = false;

    function connect() {
      ws = new WebSocket(`${wsBase}/ws/${auth!.user!.organization_id}?token=${token}`);
      ws.onopen = () => { backoff = 1000; };
      ws.onmessage = (evt) => {
        try {
          const msg: WsNotification = JSON.parse(evt.data);
          if (msg.event === "alert") {
            const d = msg.data as { title: string; severity: string; asset: string };
            showWsToast(`🚨 ${d.severity} alert: ${d.title} on ${d.asset}`, "error");
            setRefresh(v => v + 1);
          } else if (msg.event === "incident_created") {
            const d = msg.data as { title: string; severity: string };
            showWsToast(`⚡ New incident: ${d.title} (${d.severity})`, "info");
            setRefresh(v => v + 1);
          }
          setWsNotif(msg);
        } catch { /* ignore */ }
      };
      ws.onclose = () => {
        if (dead) return;
        reconnectTimer = setTimeout(() => {
          backoff = Math.min(backoff * 2, 30000);
          connect();
        }, backoff);
      };
    }

    connect();
    return () => {
      dead = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [auth?.user?.organization_id, token]);

  React.useEffect(() => {
    if (!searchQuery.trim() || searchQuery.trim().length < 2) { setSearchResults(null); return; }
    const t = setTimeout(async () => {
      setSearching(true);
      try {
        const r = await apiFetch("GET", `/api/search?q=${encodeURIComponent(searchQuery)}`, token) as SearchResults;
        setSearchResults(r);
      } catch { setSearchResults(null); }
      finally { setSearching(false); }
    }, 350);
    return () => clearTimeout(t);
  }, [searchQuery, token]);

  const coreViews: [string, React.ReactNode][] = [
    ["Command", <Radar size={18} />], ["Assets", <Boxes size={18} />], ["Endpoint", <TerminalSquare size={18} />],
    ["Vulnerabilities", <Bug size={18} />], ["Alerts", <Siren size={18} />], ["Incidents", <ClipboardList size={18} />],
    ["Rules", <FileBarChart size={18} />], ["Reports", <FileBarChart size={18} />],
    ["Observability", <Gauge size={18} />], ["GRC", <Scale size={18} />],
    ["Enterprise", <Layers size={18} />], ["Threat Intel", <Target size={18} />], ["Compliance", <ShieldAlert size={18} />],
    ["Scanner", <ScanLine size={18} />], ["APM", <Activity size={18} />],
    ["On-Call", <Bell size={18} />],
    ["Threat Graph", <Share2 size={18} />],
    ["CrowdStrike", <ShieldBan size={18} />],
  ];
  const adminViews: [string, React.ReactNode][] = isAdmin ? [["Administration", <Settings size={18} />]] : [];
  const superViews: [string, React.ReactNode][] = isSuperadmin ? [["Multi-Org", <Building2 size={18} />]] : [];

  return (
    <main>
      {wsToast && <div style={{ position: "fixed", bottom: 20, right: 20, zIndex: 9999 }}><Toast message={wsToast.message} type={wsToast.type} onClose={clearWsToast} /></div>}
      <aside className="sidebar">
        <div className="brand"><ShieldCheck size={28} /><div><strong>SecTool</strong><span>{auth.user.role} · {auth.user.email}</span></div></div>
        <nav>
          <div className="nav-section-label">Platform</div>
          {coreViews.map(([name, icon]) => (
            <button key={name} className={view === name ? "active" : ""} onClick={() => setView(name)}>{icon}{name}</button>
          ))}
          {adminViews.length > 0 && <div className="nav-section-label" style={{ marginTop: 16 }}>Admin</div>}
          {adminViews.map(([name, icon]) => (
            <button key={name} className={`${view === name ? "active" : ""} admin-nav`} onClick={() => setView(name)}>{icon}{name}</button>
          ))}
          {superViews.map(([name, icon]) => (
            <button key={name} className={`${view === name ? "active" : ""} admin-nav`} onClick={() => setView(name)}>{icon}{name}</button>
          ))}
        </nav>
        <button className="ghost" onClick={() => { localStorage.removeItem("sectool_auth"); setAuth(null); }}>Sign out</button>
      </aside>

      <section className="workspace">
        <header>
          <div>
            <p className="eyebrow">Unified security, endpoint, and observability</p>
            <h1>{view}</h1>
          </div>
          <div style={{ position: "relative" }}>
            <label className="search">
              <Search size={18} />
              <input
                placeholder="Search assets, CVEs, alerts…"
                value={searchQuery}
                onFocus={() => setSearchOpen(true)}
                onChange={e => { setSearchQuery(e.target.value); setSearchOpen(true); }}
              />
            </label>
            {searchOpen && searchQuery.trim().length >= 2 && (
              <div className="search-overlay" onMouseLeave={() => setSearchOpen(false)}>
                {searching && <p className="muted" style={{ padding: "8px 12px" }}>Searching…</p>}
                {searchResults && (
                  <>
                    {searchResults.assets.length > 0 && <><div className="search-group-label">Assets</div>{searchResults.assets.map(a => <div key={a.id} className="search-result-item" onClick={() => { setView("Assets"); setSearchOpen(false); setSearchQuery(""); }}><strong>{a.hostname}</strong> <span className="muted">{a.ip_address}</span></div>)}</>}
                    {searchResults.findings.length > 0 && <><div className="search-group-label">Findings</div>{searchResults.findings.map(f => <div key={f.id} className="search-result-item" onClick={() => { setView("Vulnerabilities"); setSearchOpen(false); setSearchQuery(""); }}><strong>{f.cve}</strong> <span className={`pill ${f.severity.toLowerCase()}`}>{f.severity}</span></div>)}</>}
                    {searchResults.alerts.length > 0 && <><div className="search-group-label">Alerts</div>{searchResults.alerts.map(a => <div key={a.id} className="search-result-item" onClick={() => { setView("Alerts"); setSearchOpen(false); setSearchQuery(""); }}><strong>{a.title}</strong> <span className="muted">{a.asset_hostname}</span></div>)}</>}
                    {searchResults.incidents.length > 0 && <><div className="search-group-label">Incidents</div>{searchResults.incidents.map(i => <div key={i.id} className="search-result-item" onClick={() => { setView("Incidents"); setSearchOpen(false); setSearchQuery(""); }}><strong>{i.title}</strong> <span className="muted">{i.status}</span></div>)}</>}
                    {!searchResults.assets.length && !searchResults.findings.length && !searchResults.alerts.length && !searchResults.incidents.length && <p className="muted" style={{ padding: "8px 12px" }}>No results for "{searchQuery}"</p>}
                  </>
                )}
              </div>
            )}
          </div>
        </header>

        {hasApiError && <div className="notice">API not reachable at <code>{API_BASE}</code>. Start the backend and seed the database.</div>}

        {view === "Command" && <CommandCenter token={token} overview={overview.data} telemetry={telemetry.data} alerts={alerts.data} chartData={chartData} />}
        {view === "Assets" && <AssetPanel assets={assets.data} token={token} isAdmin={isAdmin} onChange={() => setRefresh(v => v + 1)} />}
        {view === "Endpoint" && <EndpointView token={token} isAdmin={isAdmin} assets={assets.data} software={software.data} keys={keys.data} onCreateKey={createKey} />}
        {view === "Vulnerabilities" && <VulnerabilityView token={token} />}
        {view === "Alerts" && <AlertPanel alerts={alerts.data} expanded />}
        {view === "Rules" && <RulesPanel rules={rules.data} token={token} onChange={() => setRefresh(v => v + 1)} />}
        {view === "Reports" && <ReportsPanel report={report.data} incidents={incidents.data} token={token} />}
        {view === "Observability" && <ObservabilityView token={token} isAdmin={isAdmin} />}
        {view === "GRC" && <GrcView token={token} isAdmin={isAdmin} />}
        {view === "Incidents" && <IncidentsView token={token} isAdmin={isAdmin} />}
        {view === "Enterprise" && <EnterpriseView token={token} isAdmin={isAdmin} />}
        {view === "Threat Intel" && <ThreatIntelView token={token} isAdmin={isAdmin} />}
        {view === "Compliance" && <ComplianceView token={token} isAdmin={isAdmin} />}
        {view === "Administration" && isAdmin && <AdministrationView token={token} isSuperadmin={isSuperadmin} />}
        {view === "Multi-Org" && isSuperadmin && <MultiOrgView token={token} />}
        {view === "Scanner" && <ScannerView token={token} isAdmin={isAdmin} />}
        {view === "APM" && <ApmView token={token} isAdmin={isAdmin} />}
        {view === "On-Call" && <OnCallView token={token} isAdmin={isAdmin} />}
        {view === "Threat Graph" && <ThreatGraphView token={token} />}
        {view === "CrowdStrike" && <CrowdStrikeView token={token} isAdmin={isAdmin} />}
      </section>
    </main>
  );
}

// ── Entry point ───────────────────────────────────────────────────────────────

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode><App /></React.StrictMode>
);
