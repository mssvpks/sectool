import React from "react";
import ReactDOM from "react-dom/client";
import {
  Activity,
  AlertTriangle,
  Boxes,
  Bug,
  ClipboardList,
  Cpu,
  Database,
  FileBarChart,
  KeyRound,
  Lock,
  Radar,
  Search,
  ShieldCheck,
  Siren,
  TerminalSquare,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import "./styles.css";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

type User = { id: number; email: string; full_name: string; role: string; organization_id: number };
type AuthResponse = { access_token: string; user: User };
type Overview = {
  total_assets: number;
  online_agents: number;
  critical_findings: number;
  open_alerts: number;
  avg_cpu: number;
  avg_memory: number;
  software_packages: number;
  open_incidents: number;
};
type Asset = {
  id: number;
  hostname: string;
  ip_address: string;
  os_name: string;
  owner: string;
  environment: string;
  criticality: string;
  agent_status: string;
  last_seen: string;
};
type Finding = { id: number; cve: string; package_name: string; severity: string; cvss: number; status: string; description: string };
type Alert = { id: number; title: string; severity: string; source: string; status: string; details: string; asset_hostname: string; created_at: string };
type Telemetry = { id: number; cpu_percent: number; memory_percent: number; disk_percent: number; process_count: number; network_connections: number; captured_at: string };
type Software = { id: number; asset_id: number; name: string; version: string; vendor: string };
type Rule = { id: number; name: string; source: string; severity: string; metric: string; operator: string; threshold: number; enabled: boolean };
type Incident = { id: number; title: string; severity: string; status: string; owner: string; summary: string; created_at: string };
type EnrollmentKey = { id: number; name: string; prefix: string; is_active: boolean; created_at: string; token?: string };
type Report = {
  top_risks: string[];
  asset_count_by_criticality: Record<string, number>;
  alert_count_by_severity: Record<string, number>;
  finding_count_by_severity: Record<string, number>;
};

const fallbackOverview: Overview = {
  total_assets: 0,
  online_agents: 0,
  critical_findings: 0,
  open_alerts: 0,
  avg_cpu: 0,
  avg_memory: 0,
  software_packages: 0,
  open_incidents: 0,
};

function severityClass(value: string) {
  return `pill ${value.toLowerCase().replace(/\s+/g, "-")}`;
}

function timeLabel(value: string) {
  return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

function useApi<T>(path: string, fallback: T, token: string, refresh = 0) {
  const [data, setData] = React.useState<T>(fallback);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!token) return;
    let mounted = true;
    setLoading(true);
    fetch(`${API_BASE}${path}`, { headers: { Authorization: `Bearer ${token}` } })
      .then((response) => {
        if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
        return response.json();
      })
      .then((payload) => mounted && setData(payload))
      .catch((err: Error) => mounted && setError(err.message))
      .finally(() => mounted && setLoading(false));
    return () => {
      mounted = false;
    };
  }, [path, token, refresh]);

  return { data, loading, error };
}

async function apiPost<T>(path: string, token: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

function MetricCard({ label, value, icon, tone }: { label: string; value: string | number; icon: React.ReactNode; tone: string }) {
  return (
    <section className={`metric ${tone}`}>
      <div className="metric-icon">{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
    </section>
  );
}

function Login({ onLogin }: { onLogin: (auth: AuthResponse) => void }) {
  const [email, setEmail] = React.useState("admin@sectool.local");
  const [password, setPassword] = React.useState("ChangeMe123!");
  const [error, setError] = React.useState("");

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const response = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!response.ok) throw new Error("Login failed");
      onLogin(await response.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    }
  }

  return (
    <main className="login-shell">
      <form className="login-panel" onSubmit={submit}>
        <div className="brand large">
          <ShieldCheck size={34} />
          <div>
            <strong>SecTool</strong>
            <span>Unified security operations</span>
          </div>
        </div>
        <label>Email<input value={email} onChange={(event) => setEmail(event.target.value)} /></label>
        <label>Password<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} /></label>
        {error && <p className="form-error">{error}</p>}
        <button className="primary"><Lock size={17} />Sign in</button>
      </form>
    </main>
  );
}

function App() {
  const [auth, setAuth] = React.useState<AuthResponse | null>(() => {
    const saved = localStorage.getItem("sectool_auth");
    return saved ? JSON.parse(saved) : null;
  });
  const [view, setView] = React.useState("Command");
  const [refresh, setRefresh] = React.useState(0);
  const token = auth?.access_token ?? "";

  const overview = useApi<Overview>("/api/overview", fallbackOverview, token, refresh);
  const assets = useApi<Asset[]>("/api/assets", [], token, refresh);
  const findings = useApi<Finding[]>("/api/findings", [], token, refresh);
  const alerts = useApi<Alert[]>("/api/alerts", [], token, refresh);
  const telemetry = useApi<Telemetry[]>("/api/telemetry?limit=30", [], token, refresh);
  const software = useApi<Software[]>("/api/software", [], token, refresh);
  const keys = useApi<EnrollmentKey[]>("/api/enrollment-keys", [], token, refresh);
  const rules = useApi<Rule[]>("/api/rules", [], token, refresh);
  const incidents = useApi<Incident[]>("/api/incidents", [], token, refresh);
  const report = useApi<Report>("/api/reports/summary", { top_risks: [], asset_count_by_criticality: {}, alert_count_by_severity: {}, finding_count_by_severity: {} }, token, refresh);

  if (!auth) {
    return (
      <Login
        onLogin={(nextAuth) => {
          localStorage.setItem("sectool_auth", JSON.stringify(nextAuth));
          setAuth(nextAuth);
        }}
      />
    );
  }

  const chartData = [...telemetry.data].reverse().map((point) => ({
    time: timeLabel(point.captured_at),
    cpu: point.cpu_percent,
    memory: point.memory_percent,
    disk: point.disk_percent,
  }));
  const hasApiError = overview.error || assets.error || findings.error || alerts.error || telemetry.error;

  async function runMatch() {
    await apiPost<Finding[]>("/api/vulnerabilities/match", token, {});
    setRefresh((value) => value + 1);
  }

  async function createKey() {
    const created = await apiPost<EnrollmentKey>("/api/enrollment-keys", token, { name: `Enrollment ${new Date().toLocaleTimeString()}` });
    alert(`New agent token:\n${created.token}`);
    setRefresh((value) => value + 1);
  }

  const views = [
    ["Command", <Radar size={18} />],
    ["Assets", <Boxes size={18} />],
    ["Endpoint", <TerminalSquare size={18} />],
    ["Vulnerabilities", <Bug size={18} />],
    ["Alerts", <Siren size={18} />],
    ["Rules", <ClipboardList size={18} />],
    ["Reports", <FileBarChart size={18} />],
  ] as const;

  return (
    <main>
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={28} />
          <div>
            <strong>SecTool</strong>
            <span>{auth.user.role} · {auth.user.email}</span>
          </div>
        </div>
        <nav>
          {views.map(([name, icon]) => (
            <button key={name} className={view === name ? "active" : ""} onClick={() => setView(name)}>
              {icon}{name}
            </button>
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
          <label className="search">
            <Search size={18} />
            <input placeholder="Search assets, CVEs, alerts" />
          </label>
        </header>

        {hasApiError && <div className="notice">API is not reachable at <code>{API_BASE}</code>. Start the backend and seed the database.</div>}

        {view === "Command" && (
          <>
            <section className="metrics">
              <MetricCard label="Assets" value={overview.data.total_assets} icon={<Boxes size={20} />} tone="teal" />
              <MetricCard label="Online agents" value={overview.data.online_agents} icon={<Activity size={20} />} tone="green" />
              <MetricCard label="Critical findings" value={overview.data.critical_findings} icon={<AlertTriangle size={20} />} tone="red" />
              <MetricCard label="Open alerts" value={overview.data.open_alerts} icon={<Siren size={20} />} tone="amber" />
              <MetricCard label="Open incidents" value={overview.data.open_incidents} icon={<ClipboardList size={20} />} tone="blue" />
              <MetricCard label="Software" value={overview.data.software_packages} icon={<Database size={20} />} tone="purple" />
            </section>
            <section className="grid two">
              <TelemetryChart chartData={chartData} loading={telemetry.loading} />
              <AlertPanel alerts={alerts.data} />
            </section>
          </>
        )}

        {view === "Assets" && <AssetPanel assets={assets.data} />}
        {view === "Endpoint" && <EndpointPanel software={software.data} keys={keys.data} onCreateKey={createKey} />}
        {view === "Vulnerabilities" && <VulnerabilityPanel findings={findings.data} onMatch={runMatch} />}
        {view === "Alerts" && <AlertPanel alerts={alerts.data} expanded />}
        {view === "Rules" && <RulesPanel rules={rules.data} token={token} onChange={() => setRefresh((value) => value + 1)} />}
        {view === "Reports" && <ReportsPanel report={report.data} incidents={incidents.data} />}
      </section>
    </main>
  );
}

function TelemetryChart({ chartData, loading }: { chartData: Array<Record<string, string | number>>; loading: boolean }) {
  return (
    <div className="panel chart-panel">
      <div className="panel-title"><h2>Infrastructure telemetry</h2><span>{loading ? "Loading" : `${chartData.length} samples`}</span></div>
      <ResponsiveContainer width="100%" height={280}>
        <AreaChart data={chartData}>
          <CartesianGrid stroke="#e5e7eb" vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} />
          <YAxis tickLine={false} axisLine={false} width={34} />
          <Tooltip />
          <Area type="monotone" dataKey="cpu" stroke="#2563eb" fill="#dbeafe" strokeWidth={2} />
          <Area type="monotone" dataKey="memory" stroke="#0f766e" fill="#ccfbf1" strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function AlertPanel({ alerts, expanded = false }: { alerts: Alert[]; expanded?: boolean }) {
  return (
    <div className="panel">
      <div className="panel-title"><h2>Priority alerts</h2><span>{alerts.length} total</span></div>
      <div className="alert-list">
        {alerts.slice(0, expanded ? 50 : 5).map((alert) => (
          <article className="alert-row" key={alert.id}>
            <span className={severityClass(alert.severity)}>{alert.severity}</span>
            <div><strong>{alert.title}</strong><p>{alert.asset_hostname} | {alert.source} | {alert.status}</p><small>{alert.details}</small></div>
          </article>
        ))}
      </div>
    </div>
  );
}

function AssetPanel({ assets }: { assets: Asset[] }) {
  return (
    <div className="panel">
      <div className="panel-title"><h2>Asset inventory</h2><span>{assets.length} enrolled</span></div>
      <div className="table">
        <div className="row head"><span>Host</span><span>Owner</span><span>Criticality</span><span>Agent</span></div>
        {assets.map((asset) => (
          <div className="row" key={asset.id}>
            <span><strong>{asset.hostname}</strong><small>{asset.ip_address} | {asset.os_name}</small></span>
            <span>{asset.owner}</span>
            <span className={severityClass(asset.criticality)}>{asset.criticality}</span>
            <span className={`status ${asset.agent_status.toLowerCase()}`}>{asset.agent_status}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function EndpointPanel({ software, keys, onCreateKey }: { software: Software[]; keys: EnrollmentKey[]; onCreateKey: () => void }) {
  return (
    <section className="grid two">
      <div className="panel">
        <div className="panel-title"><h2>Software inventory</h2><span>{software.length} packages</span></div>
        <div className="compact-list">{software.map((item) => <p key={item.id}><strong>{item.name}</strong> {item.version} | {item.vendor}</p>)}</div>
      </div>
      <div className="panel">
        <div className="panel-title"><h2>Agent enrollment</h2><button className="primary small" onClick={onCreateKey}><KeyRound size={16} />New key</button></div>
        <div className="compact-list">{keys.map((key) => <p key={key.id}><strong>{key.name}</strong> prefix {key.prefix} | {key.is_active ? "Active" : "Disabled"}</p>)}</div>
      </div>
    </section>
  );
}

function VulnerabilityPanel({ findings, onMatch }: { findings: Finding[]; onMatch: () => void }) {
  return (
    <div className="panel">
      <div className="panel-title"><h2>Vulnerability queue</h2><button className="primary small" onClick={onMatch}><Bug size={16} />Match CVEs</button></div>
      <div className="finding-list">
        {findings.map((finding) => (
          <article className="finding" key={finding.id}>
            <div><span className={severityClass(finding.severity)}>{finding.severity}</span><strong>{finding.cve}</strong></div>
            <p>{finding.package_name} | CVSS {finding.cvss} | {finding.status}</p>
            <small>{finding.description}</small>
          </article>
        ))}
      </div>
    </div>
  );
}

function RulesPanel({ rules, token, onChange }: { rules: Rule[]; token: string; onChange: () => void }) {
  const [name, setName] = React.useState("High memory utilization");
  async function addRule() {
    await apiPost<Rule>("/api/rules", token, { name, source: "Telemetry", severity: "Medium", metric: "memory_percent", operator: ">=", threshold: 85, enabled: true });
    setName("");
    onChange();
  }
  return (
    <section className="grid two">
      <div className="panel">
        <div className="panel-title"><h2>Detection rules</h2><span>{rules.length} enabled rules</span></div>
        <div className="compact-list">{rules.map((rule) => <p key={rule.id}><strong>{rule.name}</strong> {rule.metric} {rule.operator} {rule.threshold} | {rule.severity}</p>)}</div>
      </div>
      <div className="panel action-panel">
        <h2>Create rule</h2>
        <input value={name} onChange={(event) => setName(event.target.value)} />
        <button className="primary" onClick={addRule}><ClipboardList size={17} />Add memory rule</button>
      </div>
    </section>
  );
}

function ReportsPanel({ report, incidents }: { report: Report; incidents: Incident[] }) {
  return (
    <section className="grid two">
      <div className="panel">
        <div className="panel-title"><h2>Executive risk summary</h2><span>{report.top_risks.length} top risks</span></div>
        <div className="compact-list">{report.top_risks.map((risk) => <p key={risk}>{risk}</p>)}</div>
      </div>
      <div className="panel">
        <div className="panel-title"><h2>Incidents</h2><span>{incidents.length} records</span></div>
        <div className="compact-list">{incidents.map((incident) => <p key={incident.id}><strong>{incident.title}</strong> {incident.severity} | {incident.status} | {incident.owner}</p>)}</div>
      </div>
    </section>
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
