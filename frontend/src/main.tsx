import React from "react";
import ReactDOM from "react-dom/client";
import {
  Activity, AlertTriangle, Boxes, Bug, ClipboardList, Database,
  FileBarChart, KeyRound, Lock, Radar, Search, Settings, ShieldCheck,
  ShieldAlert, Siren, TerminalSquare, Users, Server, Mail, BookKey,
  ChevronRight, Play, Trash2, Download, RefreshCw, Plus, X,
  Cpu, Globe, FileSearch, ShieldBan, AlertCircle, Eye, CheckCheck,
  Zap, MonitorX, Network,
  Gauge, BarChart2, LayoutDashboard, ScrollText, SquarePen,
  Scale, Shield, Building2, ClipboardCheck, FileText, BarChart3,
  Target, Crosshair, FlaskConical, Puzzle, Award, TrendingUp, TrendingDown,
  CheckCircle2, XCircle, MinusCircle, Layers,
  ScanLine, GitBranch, Ambulance, Workflow, Binary, PieChart,
  HardDrive, Share2, TestTube2, ChevronDown, ChevronUp, Send,
  Pencil, PauseCircle, UserCheck, BookOpen, Bell,
  GraduationCap, Globe2, BarChartHorizontal,
  Cloud, Box, Package,
} from "lucide-react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import "./styles.css";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

// ── Types ─────────────────────────────────────────────────────────────────────

type User = { id: number; email: string; full_name: string; role: string; organization_id: number };
type AuthResponse = { access_token: string; user: User };
type Overview = { total_assets: number; online_agents: number; critical_findings: number; open_alerts: number; avg_cpu: number; avg_memory: number; software_packages: number; open_incidents: number };
type Asset = { id: number; hostname: string; ip_address: string; os_name: string; owner: string; environment: string; criticality: string; agent_status: string; last_seen: string };
type Finding = {
  id: number; cve: string; package_name: string; severity: string; cvss: number; status: string;
  description: string; asset_id: number; asset_hostname?: string; asset_criticality?: string;
  asset_environment?: string; assigned_to?: string; due_date?: string; risk_score?: number;
  remediation_notes?: string; remediated_at?: string; verified_at?: string; sla_status?: string;
  cve_detail?: { description: string; cvss_v3?: number; cvss_v2?: number; severity?: string; vector_string?: string; published_at?: string };
};
type Alert = { id: number; title: string; severity: string; source: string; status: string; details: string; asset_hostname: string; created_at: string };
type Telemetry = { id: number; cpu_percent: number; memory_percent: number; disk_percent: number; process_count: number; network_connections: number; captured_at: string };
type Software = { id: number; asset_id: number; name: string; version: string; vendor: string };
type Rule = { id: number; name: string; source: string; severity: string; metric: string; operator: string; threshold: number; enabled: boolean };
type Incident = { id: number; title: string; severity: string; status: string; owner: string; summary: string; created_at: string };
type EnrollmentKey = { id: number; name: string; prefix: string; is_active: boolean; created_at: string; token?: string };
type Report = { top_risks: string[]; asset_count_by_criticality: Record<string, number>; alert_count_by_severity: Record<string, number>; finding_count_by_severity: Record<string, number> };
type CisHost = { id: number; name: string; hostname: string; port: number; username: string; os_type: string; description?: string; notify_email?: string; schedule_cron?: string; schedule_enabled: boolean; jump_host_id?: number; jump_host_name?: string; last_audit_status?: string; last_audit_at?: string; last_score?: string };
type CisAudit = { id: number; host_id: number; host_name?: string; started_at: string; finished_at?: string; status: string; total: number; passed: number; failed: number; warned: number; score_pct?: string; triggered_by: string; error_message?: string; raw_json?: string; log_output?: string };
type AdminUser = { id: number; email: string; full_name: string; role: string; is_active: boolean; organization_id: number; created_at: string };
type DbConfig = { host: string; port: number; name: string; user: string; password: string; ssl_mode: string; source: string };
type SmtpConfig = { id?: number; smtp_host: string; smtp_port: number; smtp_username: string; smtp_password?: string; from_address: string; use_tls: boolean };
type ProcessInfo = { id: number; pid: number; name: string; exe_path: string; cmd_line: string; parent_pid?: number; parent_name: string; username: string; cpu_percent: number; memory_mb: number; captured_at: string };
type NetworkFlow = { id: number; local_addr: string; local_port: number; remote_addr: string; remote_port: number; protocol: string; state: string; pid?: number; process_name: string; captured_at: string };
type FimEvent = { id: number; asset_id: number; asset_hostname: string; path: string; event_type: string; file_hash: string; captured_at: string };
type ThreatIOC = { id: number; ioc_type: string; value: string; description?: string; severity: string; source: string; active: boolean; created_by: string; created_at: string };
type ThreatHit = { id: number; matched_value: string; matched_at: string; reviewed: boolean; reviewed_by?: string; ioc: ThreatIOC; asset_hostname: string; asset_id: number; context: Record<string, unknown> };
type ResponseAction = { id: number; asset_id: number; asset_hostname?: string; action_type: string; target?: string; parameters: Record<string, unknown>; status: string; initiated_by: string; initiated_at: string; completed_at?: string; result?: string };
type EdrStats = { active_iocs: number; open_threats: number; fim_events: number; pending_actions: number };
type LogEntry = { id: number; source: string; level: string; message: string; timestamp: string; asset_id?: number; structured: Record<string, unknown> };
type LogStats = { total: number; by_level: Record<string, number>; hours: number };
type MetricSeries = { id: number; name: string; unit?: string; description?: string; tags: Record<string, string>; created_at: string; latest?: number };
type MetricPoint = { timestamp: string; value: number };
type ObsAlertRule = { id: number; name: string; operator: string; threshold: number; severity: string; enabled: boolean; series_id: number; series_name: string; series_unit?: string };
type DashboardSummary = { id: number; name: string; description?: string; created_by: string; created_at: string; widget_count: number };
type Widget = { id: number; widget_type: string; title: string; config: Record<string, unknown>; position: number; width: number; data: unknown };
type DashboardDetail = { id: number; name: string; description?: string; created_by: string; created_at: string; widgets: Widget[] };

// ── Phase 5 types ─────────────────────────────────────────────────────────────

type GrcRisk = { id: number; title: string; description?: string; category: string; likelihood: number; impact: number; risk_score: number; residual_score?: number; status: string; treatment?: string; treatment_plan?: string; treatment_requested_by?: string; treatment_review_status?: string; treatment_reviewed_by?: string; treatment_reviewed_at?: string; treatment_review_notes?: string; owner?: string; review_date?: string; created_by: string; created_at: string };
type GrcPolicy = { id: number; title: string; category: string; version: string; status: string; owner?: string; content?: string; approved_by?: string; approved_at?: string; effective_date?: string; review_date?: string; created_by: string; created_at: string };
type GrcFramework = { id: number; name: string; version: string; description?: string; control_count: number };
type GrcControl = { id: number; control_ref: string; domain: string; title: string; description?: string; status: string; implementation_notes?: string; owner?: string; last_tested?: string; test_result?: string; evidence_ref?: string };
type GrcAudit = { id: number; name: string; framework_id?: number; framework_name?: string; audit_type: string; status: string; scope?: string; lead_auditor?: string; start_date?: string; end_date?: string; conclusion?: string; created_by: string; finding_count: number; open_findings: number };
type GrcAuditFinding = { id: number; audit_id: number; title: string; severity: string; description?: string; recommendation?: string; status: string; remediation_due?: string };
type GrcVendor = { id: number; name: string; category: string; website?: string; data_access_level: string; criticality: string; status: string; contact_name?: string; contact_email?: string; contract_expiry?: string; risk_score?: number; notes?: string; created_by: string; assessment_count: number };
type GrcOverview = { risk_counts: Record<string, number>; policy_counts: Record<string, number>; open_audit_findings: number; high_risk_vendors: number; framework_compliance: { framework: string; total: number; implemented: number; pct: number }[]; risk_heatmap: { likelihood: number; impact: number; count: number }[] };
type FrameworkStats = { total: number; implemented: number; in_progress: number; not_applicable: number; not_started: number; compliance_pct: number };
type SLO = { id: number; name: string; description?: string; service_name: string; slo_type: string; target_percent: number; window_days: number; series_id?: number; status: string; current_value?: number; error_budget_remaining?: number; created_by: string; created_at: string };
type SyntheticCheck = { id: number; name: string; check_type: string; target_url: string; interval_minutes: number; timeout_seconds: number; expected_status: number; keyword_match?: string; enabled: boolean; last_checked_at?: string; last_status?: string; last_latency_ms?: number; consecutive_failures: number; created_by: string };
type ThreatFeed = { id: number; name: string; source_type: string; source_url?: string; description?: string; last_sync_at?: string; indicator_count: number; active: boolean; created_by: string; created_at: string };
type MitreTactic = { id: number; tactic_id: string; name: string; description?: string; url?: string };
type MitreTechnique = { id: number; technique_id: string; name: string; tactic_ids: string[]; is_subtechnique: boolean; url?: string };
type MitreCoverage = { techniques_observed: number; total_techniques: number; tactic_hit_counts: Record<string, number>; technique_coverage: { technique_id: string; name: string; tactic_ids: string[]; is_subtechnique: boolean; hit_count: number }[] };
type PostureScore = { total_score: number; grade: string; components: Record<string, number>; details: Record<string, number | string>; trend: string };
type PatchRecord = { id: number; asset_id: number; cve?: string; package_name: string; installed_version: string; patched_version?: string; status: string; priority: string; scheduled_at?: string; applied_at?: string; applied_by?: string; notes?: string; created_at: string };
type DiscoveredHost = { id: number; ip_address: string; hostname?: string; open_ports: number[]; os_guess?: string; is_enrolled: boolean; first_seen: string; last_seen: string; scan_id?: string };
type Playbook = { id: number; name: string; description?: string; trigger_type: string; enabled: boolean; steps: { title: string; description: string; auto?: boolean }[]; created_by: string; created_at: string };
type IncidentTimelineEntry = { id: number; event_type: string; body: string; author_email: string; created_at: string };
type SearchResults = { assets: { id: number; hostname: string; ip_address: string; os_name: string }[]; findings: { id: number; cve: string; package_name: string; severity: string }[]; alerts: { id: number; title: string; severity: string; asset_hostname: string }[]; incidents: { id: number; title: string; severity: string; status: string }[] };
type WebhookConfig = { id: number; name: string; url: string; enabled: boolean; notify_critical: boolean; notify_high: boolean; notify_medium: boolean; created_at?: string };

// ── New Phase 6 types ──────────────────────────────────────────────────────────
type VulnException = { id: number; finding_id: number; reason: string; exception_type: string; requested_by: string; approved_by?: string; approved_at?: string; expires_at?: string; status: string; created_at: string };
type EvidenceFile = { id: number; control_ref?: string; audit_id?: number; name: string; file_type: string; url?: string; description?: string; uploaded_by: string; created_at: string };
type PlaybookRun = { id: number; playbook_id: number; trigger_type: string; trigger_ref?: string; status: string; steps_result: { step: number; title: string; status: string; output: string }[]; started_by: string; started_at: string; completed_at?: string };
type ApiKey = { id: number; name: string; prefix: string; created_by: string; is_active: boolean; created_at: string; expires_at?: string; last_used_at?: string; key?: string };
type AuditLogEntry = { id: number; user_email?: string; method: string; path: string; status_code: number; ip_address?: string; created_at: string };
type OidcConfig = { id?: number; enabled: boolean; provider_name: string; issuer_url: string; client_id: string; redirect_uri: string; scopes: string; default_role?: string; group_claim?: string; group_role_map_json?: string; updated_at?: string };
type ProcessNode = { pid: number; name: string; exe_path?: string; cmd_line?: string; username?: string; cpu_percent: number; memory_mb: number; parent_pid?: number; children: ProcessNode[] };
type WsNotification = { event: string; data: Record<string, unknown> };

// ── Phase 8 types ─────────────────────────────────────────────────────────────
type ScanTarget = { id: number; name: string; target_type: string; host: string; port: number; username?: string; credential_type: string; last_scan_at?: string; last_scan_status?: string; enabled: boolean; created_by: string; created_at: string };
type ScanResult = { id: number; target_id: number; scan_type: string; status: string; findings_count?: number; high_count?: number; medium_count?: number; error_message?: string; triggered_by: string; started_at?: string; finished_at?: string; data?: Record<string, unknown> };
type BehaviorRule = { id?: number; name: string; description?: string; rule_type: string; severity: string; mitre_technique?: string; enabled: boolean; builtin: boolean; conditions: { field: string; op: string; value: unknown }[] };
type BehaviorEvent = { id: number; asset_id: number; rule_name: string; event_type: string; severity: string; mitre_technique?: string; reviewed: boolean; reviewed_by?: string; details: Record<string, unknown>; created_at: string };
type CorrelatedAlert = { id: number; title: string; description: string; severity: string; status: string; tactic?: string; alert_ids: number[]; behavior_event_ids: number[]; asset_ids: number[]; incident_id?: number; created_at: string; resolved_at?: string };
type WorkflowTemplate = { id: number; name: string; description?: string; trigger_type: string; steps: { title: string; description: string; assignee_role?: string; sla_hours?: number }[]; enabled: boolean; created_by: string; created_at: string };
type WorkflowInstance = { id: number; template_id: number; template_name?: string; ref_type?: string; ref_id?: number; status: string; current_step: number; steps_state: { step: number; title: string; status: string; acted_by?: string; acted_at?: string; note?: string }[]; created_by: string; created_at: string; completed_at?: string };
// ── Qualys 100% types ──────────────────────────────────────────────────────────
type EpssEntry = { cve_id: string; epss_probability: number | null; epss_percentile: number | null; score_date?: string };
type NetworkScanJob = { id: number; name: string; target: string; scan_type: string; status: string; hosts_discovered: number; open_ports_found: number; triggered_by: string; created_at: string; finished_at?: string; error_message?: string };
type NetworkHost = { id: number; ip_address: string; hostname?: string; os_guess?: string; status: string; open_ports: { port: number; protocol: string; service: string; version: string }[]; risk_score: number };
type DastJob = { id: number; name: string; target_url: string; status: string; findings_count: number; critical_count: number; high_count: number; created_at: string; finished_at?: string };
type DastFindingT = { id: number; template_id?: string; name: string; severity: string; matched_url?: string; description?: string; remediation?: string; cvss?: number; cve?: string; status: string; tags: string[] };
type CspmRuleT = { id: number; rule_id: string; provider: string; service: string; title: string; severity: string; description?: string; remediation?: string; enabled: boolean };
type CspmFindingT = { id: number; rule_id: string; provider: string; account_id?: string; region?: string; resource_id?: string; resource_type?: string; severity: string; title: string; description?: string; status: string; detected_at: string };
type ContainerJob = { id: number; image: string; registry?: string; status: string; os_name?: string; findings_count: number; critical_count: number; high_count: number; triggered_by: string; created_at: string; finished_at?: string };
type ContainerFindingT = { id: number; cve?: string; package_name: string; installed_version?: string; fixed_version?: string; severity: string; cvss?: number; title?: string; description?: string; layer?: string; status: string };
type CertScan = { id: number; host: string; port: number; subject_cn?: string; issuer?: string; days_until_expiry?: number; tls_version?: string; grade?: string; is_expired: boolean; is_self_signed: boolean; has_weak_cipher: boolean; has_old_tls: boolean; issues: string[]; scanned_at: string };
// ── CrowdStrike types ──────────────────────────────────────────────────────────
type YaraRuleT = { id: number; name: string; description?: string; rule_text: string; severity: string; enabled: boolean; compiled_ok: boolean; tags: string[]; created_by: string; created_at: string };
type YaraMatchT = { id: number; rule_name: string; severity: string; asset_id?: number; fim_event_id?: number; file_path?: string; file_hash?: string; matched_strings: string[]; reviewed: boolean; reviewed_by?: string; matched_at: string };
type AdEventT = { id: number; event_id: number; event_type: string; username?: string; domain?: string; source_ip?: string; workstation?: string; logon_type?: number; failure_reason?: string; target_object?: string; severity: string; risk_flag: boolean; created_at: string };
type IdentityStatsT = { total_events: number; risk_events: number; failed_logons: number; lockouts: number; brute_force_suspects: { username: string; failed_count: number }[]; top_source_ips: { ip: string; count: number }[] };
type DcPolicyT = { id: number; name: string; action: string; vendor_id?: string; product_id?: string; serial_number?: string; device_class?: string; description?: string; enabled: boolean; created_by: string; created_at: string };
type UsbEventT = { id: number; asset_id?: number; event_action: string; vendor_id?: string; product_id?: string; vendor_name?: string; product_name?: string; serial_number?: string; device_class?: string; policy_action?: string; created_at: string };
type ZtaScoreT = { id: number; asset_id: number; overall_score: number; patch_score: number; auth_score: number; integrity_score: number; agent_score: number; fim_score: number; usb_score: number; firewall_score: number; grade: string; details: Record<string, number>; computed_at: string };
type FirewallRuleT = { id: number; name: string; direction: string; protocol: string; local_port?: string; remote_ip?: string; remote_port?: string; action: string; priority: number; enabled: boolean; platform: string; description?: string; created_by: string; created_at: string };
type FwChangeT = { id: number; rule_id?: number; asset_id?: number; change_type: string; changed_by: string; diff?: Record<string, unknown>; created_at: string };
type RansomwareT = { id: number; asset_id?: number; fim_event_id?: number; file_path?: string; file_hash?: string; entropy_score?: number; entropy_delta?: number; extension_changed: boolean; original_extension?: string; new_extension?: string; rapid_modification: boolean; indicator_type: string; confidence: string; status: string; reviewed_by?: string; created_at: string };
type CsOverview = { yara_rules: number; yara_matches_24h: number; yara_unreviewed: number; identity_risk_events_24h: number; lockouts_24h: number; usb_blocked_24h: number; dc_policies: number; firewall_rules: number; ransomware_open: number; low_zta_assets: number; behavior_rules: number };
type BcpPlan = { id: number; name: string; description?: string; plan_type: string; rto_hours?: number; rpo_hours?: number; status: string; owner?: string; last_tested?: string; next_review?: string; created_by: string; created_at: string };
type BcpScenario = { id: number; plan_id: number; name: string; description?: string; likelihood: string; impact: string; recovery_steps?: string; responsible_team?: string };
type VendorQuestionnaire = { id: number; vendor_id?: number; vendor_name?: string; title: string; status: string; score?: number; assignee_email?: string; questions: { id: number; question: string; category: string; answer?: string; score?: number; notes?: string }[]; created_by: string; created_at: string; submitted_at?: string };
type ApmService = { id: number; name: string; language?: string; version?: string; environment?: string; last_seen?: string; traces_1h: number; errors_1h: number; error_rate: number; avg_latency_ms?: number };
type ApmTrace = { id: number; service_id: number; trace_id: string; root_operation: string; http_method?: string; http_url?: string; http_status?: number; duration_ms: number; error: boolean; error_message?: string; span_count: number; started_at?: string };
type LogPipeline = { id: number; name: string; description?: string; source_filter?: string; enabled: boolean; rules: { type: string; pattern: string; target_field?: string }[]; created_by: string; created_at: string };

// ── Phase 9 types ─────────────────────────────────────────────────────────────
type AssetTag = { id: number; asset_id: number; tag_name: string; tag_value?: string; color: string; created_by: string; created_at: string };
type PolicyVersion = { id: number; policy_id: number; version_number: number; version_label: string; change_notes?: string; changed_by: string; created_at: string; content_length: number };
type PolicyDiff = { v1: PolicyVersion; v2: PolicyVersion; diff: string; additions: number; deletions: number };
type AgentCommand = { id: number; asset_id: number; command_type: string; parameters: Record<string, unknown>; status: string; created_at: string; acknowledged_at?: string; executed_at?: string };
type ThreatGraphNode = { id: string; type: string; label: string; severity: string; ip?: string; environment?: string; criticality?: string; mitre?: string; tactic?: string; source?: string; created_at?: string };
type ThreatGraphEdge = { source: string; target: string; label: string };
type ThreatGraph = { nodes: ThreatGraphNode[]; edges: ThreatGraphEdge[]; hours: number; asset_count: number; alert_count: number; event_count: number; correlation_count: number };
type ServiceMapNode = { id: string; name: string; language?: string; environment?: string; total_traces: number; error_rate: number; avg_latency_ms?: number };
type ServiceMap = { nodes: ServiceMapNode[]; edges: { source: string; target: string; call_count: number }[]; hours: number };

// ── API helpers ───────────────────────────────────────────────────────────────

function useApi<T>(path: string, fallback: T, token: string, refresh = 0) {
  const [data, setData] = React.useState<T>(fallback);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    if (!token || !path) { setLoading(false); return; }
    let mounted = true;
    setLoading(true);
    fetch(`${API_BASE}${path}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => { if (!r.ok) throw new Error(`${r.status} ${r.statusText}`); return r.json(); })
      .then(d => mounted && setData(d))
      .catch((e: Error) => mounted && setError(e.message))
      .finally(() => mounted && setLoading(false));
    return () => { mounted = false; };
  }, [path, token, refresh]);
  return { data, loading, error, setData };
}

async function apiFetch(method: string, path: string, token: string, body?: unknown): Promise<unknown> {
  const r = await fetch(`${API_BASE}${path}`, {
    method,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  if (!r.ok) {
    const text = await r.text();
    let msg = text;
    try { msg = JSON.parse(text).detail ?? text; } catch { /* ignore */ }
    throw new Error(msg);
  }
  if (r.status === 204) return null;
  return r.json();
}

// ── Small helpers ─────────────────────────────────────────────────────────────

function severityClass(v: string) { return `pill ${v.toLowerCase().replace(/\s+/g, "-")}`; }
function timeLabel(v: string) { return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(v)); }
function fmtDate(v: string | undefined) { return v ? new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(v)) : "—"; }
function scoreColor(s: string | undefined): string {
  if (!s) return "#64748b";
  const n = parseFloat(s);
  if (n >= 80) return "#16a34a";
  if (n >= 60) return "#d97706";
  return "#dc2626";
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

function Toast({ message, type, onClose }: { message: string; type: "success" | "error" | "info"; onClose: () => void }) {
  React.useEffect(() => { const t = setTimeout(onClose, 4000); return () => clearTimeout(t); }, []);
  return (
    <div className={`toast toast-${type}`}>
      <span>{message}</span>
      <button onClick={onClose}><X size={14} /></button>
    </div>
  );
}

function useToast() {
  const [toast, setToast] = React.useState<{ message: string; type: "success" | "error" | "info" } | null>(null);
  const show = (message: string, type: "success" | "error" | "info" = "success") => setToast({ message, type });
  const clear = () => setToast(null);
  return { toast, show, clear };
}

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
    const ws = new WebSocket(`${wsBase}/ws/${auth.user.organization_id}?token=${token}`);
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
    return () => ws.close();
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

// ── Existing panels ───────────────────────────────────────────────────────────

function AlertPanel({ alerts, expanded = false }: { alerts: Alert[]; expanded?: boolean }) {
  const [pageSize, setPageSize] = React.useState(expanded ? 50 : 5);
  const shown = alerts.slice(0, pageSize);
  const hasMore = pageSize < alerts.length;
  return (
    <div className="panel">
      <div className="panel-title"><h2>Priority alerts</h2><span>{alerts.length} total</span></div>
      <div className="alert-list">
        {shown.map(a => (
          <article className="alert-row" key={a.id}>
            <span className={severityClass(a.severity)}>{a.severity}</span>
            <div><strong>{a.title}</strong><p>{a.asset_hostname} | {a.source} | {a.status}</p><small>{a.details}</small></div>
          </article>
        ))}
      </div>
      {hasMore && (
        <div style={{ padding: "10px 16px", textAlign: "center", borderTop: "1px solid var(--border)" }}>
          <button className="ghost small" onClick={() => setPageSize(s => s + 50)}>
            Show more ({shown.length} of {alerts.length})
          </button>
        </div>
      )}
    </div>
  );
}

function AssetPanel({ assets, token, isAdmin, onChange }: { assets: Asset[]; token: string; isAdmin: boolean; onChange: () => void }) {
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [detailTab, setDetailTab] = React.useState<"tags" | "commands">("tags");
  const [editing, setEditing] = React.useState<Asset | null>(null);
  const [editForm, setEditForm] = React.useState({ owner: "", criticality: "", environment: "" });
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);

  function toggle(id: number) {
    setExpanded(prev => (prev === id ? null : id));
    setDetailTab("tags");
  }

  function openEdit(e: React.MouseEvent, a: Asset) {
    e.stopPropagation();
    setEditing(a);
    setEditForm({ owner: a.owner, criticality: a.criticality, environment: a.environment });
  }

  async function saveEdit() {
    if (!editing) return;
    try {
      await apiFetch("PATCH", `/api/assets/${editing.id}`, token, editForm);
      setEditing(null); onChange(); setToast({ msg: "Asset updated", type: "success" });
    } catch (err: unknown) { setToast({ msg: err instanceof Error ? err.message : String(err), type: "error" }); }
  }

  async function deleteAsset(e: React.MouseEvent, id: number) {
    e.stopPropagation();
    if (!confirm("Delete this asset and all associated data?")) return;
    try {
      await apiFetch("DELETE", `/api/assets/${id}`, token);
      onChange(); setToast({ msg: "Asset deleted", type: "success" });
    } catch (err: unknown) { setToast({ msg: err instanceof Error ? err.message : String(err), type: "error" }); }
  }

  return (
    <div className="panel">
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      {editing && (
        <div className="modal-overlay" onClick={() => setEditing(null)}>
          <div className="modal" onClick={e => e.stopPropagation()}>
            <h3>Edit Asset — {editing.hostname}</h3>
            <label>Owner<input value={editForm.owner} onChange={e => setEditForm(f => ({ ...f, owner: e.target.value }))} /></label>
            <label>Criticality<select value={editForm.criticality} onChange={e => setEditForm(f => ({ ...f, criticality: e.target.value }))}>{["Low","Medium","High","Critical"].map(c => <option key={c}>{c}</option>)}</select></label>
            <label>Environment<select value={editForm.environment} onChange={e => setEditForm(f => ({ ...f, environment: e.target.value }))}>{["Production","Staging","Development","Test"].map(c => <option key={c}>{c}</option>)}</select></label>
            <div className="form-actions"><button className="primary" onClick={saveEdit}>Save</button><button onClick={() => setEditing(null)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel-title"><h2>Asset inventory</h2><span>{assets.length} enrolled</span></div>
      <div className="table">
        <div className="row head"><span>Host</span><span>Owner</span><span>Criticality</span><span>Agent</span><span></span></div>
        {assets.map(a => (
          <React.Fragment key={a.id}>
            <div className="row" style={{ cursor: "pointer" }} onClick={() => toggle(a.id)}>
              <span><strong>{a.hostname}</strong><small>{a.ip_address} | {a.os_name}</small></span>
              <span>{a.owner}</span>
              <span className={severityClass(a.criticality)}>{a.criticality}</span>
              <span className={`status ${a.agent_status.toLowerCase()}`}>{a.agent_status}</span>
              <span style={{ textAlign: "right", display: "flex", alignItems: "center", gap: 4 }}>
                {isAdmin && <button className="ghost" style={{ padding: "2px 6px" }} onClick={e => openEdit(e, a)}><Pencil size={13} /></button>}
                {isAdmin && <button className="ghost" style={{ padding: "2px 6px", color: "#dc2626" }} onClick={e => deleteAsset(e, a.id)}><Trash2 size={13} /></button>}
                {expanded === a.id ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </span>
            </div>
            {expanded === a.id && (
              <div style={{ padding: "12px 16px 16px", background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}>
                <div className="tab-bar" style={{ marginBottom: 12 }}>
                  <button className={detailTab === "tags" ? "tab active" : "tab"} style={{ fontSize: 12, padding: "4px 12px" }} onClick={e => { e.stopPropagation(); setDetailTab("tags"); }}>Tags</button>
                  <button className={detailTab === "commands" ? "tab active" : "tab"} style={{ fontSize: 12, padding: "4px 12px" }} onClick={e => { e.stopPropagation(); setDetailTab("commands"); }}>Agent Commands</button>
                </div>
                {detailTab === "tags" && <AssetTagsPanel token={token} assetId={a.id} />}
                {detailTab === "commands" && <AgentCommandsPanel token={token} assetId={a.id} />}
              </div>
            )}
          </React.Fragment>
        ))}
      </div>
    </div>
  );
}

// ── Endpoint / EDR View ───────────────────────────────────────────────────────

function EndpointView({ token, isAdmin, assets, software, keys, onCreateKey }: {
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

function EdrConsole({ token, assets }: { token: string; assets: Asset[] }) {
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

function IocPanel({ token, isAdmin, showToast }: {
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

function ThreatsPanel({ token, showToast }: {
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

function ResponsePanel({ token, isAdmin, assets, showToast }: {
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

function VulnerabilityView({ token }: { token: string }) {
  const [refresh, setRefresh] = React.useState(0);
  const [severityFilter, setSeverityFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("");
  const [slaFilter, setSlaFilter] = React.useState("");
  const [selected, setSelected] = React.useState<Finding | null>(null);
  const [limit, setLimit] = React.useState(100);
  const { toast, show, clear } = useToast();

  const statsApi = useApi<{ by_severity: Record<string, number>; by_status: Record<string, number>; sla: { overdue: number; at_risk: number; unassigned: number }; top_risk: Finding[] }>("/api/vuln/stats", { by_severity: {}, by_status: {}, sla: { overdue: 0, at_risk: 0, unassigned: 0 }, top_risk: [] }, token, refresh);

  const params = new URLSearchParams({ limit: String(limit) });
  if (severityFilter) params.set("severity", severityFilter);
  if (statusFilter) params.set("status", statusFilter);
  const findings = useApi<Finding[]>(`/api/vuln/findings?${params}`, [], token, refresh);

  const displayed = slaFilter ? findings.data.filter(f => f.sla_status === slaFilter) : findings.data;
  const hasMore = findings.data.length === limit;

  async function syncCveFeeds() {
    show("Syncing CVE feeds (NVD + CISA KEV)…", "info");
    try {
      await apiFetch("POST", "/api/vuln/cve/sync", token, {});
      show("CVE feeds synced", "success");
      setRefresh(v => v + 1);
    } catch (e) { show((e as Error).message, "error"); }
  }

  async function runMatch() {
    await apiFetch("POST", "/api/vulnerabilities/match", token, {});
    await apiFetch("POST", "/api/vuln/enrich", token, {});
    setRefresh(v => v + 1);
    show("CVE scan complete — findings enriched with risk scores");
  }

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      {selected ? (
        <FindingDetailPanel finding={selected} token={token} onBack={() => { setSelected(null); setRefresh(v => v + 1); }} showToast={show} />
      ) : (
        <>
          {/* Stats row */}
          <div className="vuln-stats-row">
            {[
              { label: "Critical", value: statsApi.data.by_severity["Critical"] ?? 0, color: "#991b1b" },
              { label: "High", value: statsApi.data.by_severity["High"] ?? 0, color: "#9a3412" },
              { label: "Medium", value: statsApi.data.by_severity["Medium"] ?? 0, color: "#92400e" },
              { label: "Open", value: statsApi.data.by_status["Open"] ?? 0, color: "#1d4ed8" },
              { label: "Overdue", value: statsApi.data.sla.overdue, color: "#dc2626" },
              { label: "At Risk", value: statsApi.data.sla.at_risk, color: "#d97706" },
              { label: "Unassigned", value: statsApi.data.sla.unassigned, color: "#64748b" },
            ].map(({ label, value, color }) => (
              <div key={label} className="vuln-stat-card">
                <span style={{ color, fontSize: 26, fontWeight: 800 }}>{value}</span>
                <small>{label}</small>
              </div>
            ))}
          </div>

          {/* Filters + actions */}
          <div className="vuln-toolbar">
            <select className="filter-select" value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}>
              <option value="">All severities</option>
              {["Critical","High","Medium","Low"].map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <select className="filter-select" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
              <option value="">All statuses</option>
              {["Open","In Progress","Remediated","Verified","Accepted"].map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <select className="filter-select" value={slaFilter} onChange={e => setSlaFilter(e.target.value)}>
              <option value="">All SLA</option>
              <option value="overdue">Overdue</option>
              <option value="at-risk">At Risk</option>
              <option value="on-track">On Track</option>
            </select>
            <div style={{ flex: 1 }} />
            <button className="ghost small" onClick={syncCveFeeds}><RefreshCw size={15} />Sync CVE Feeds</button>
            <button className="primary small" onClick={runMatch}><Bug size={15} />Scan &amp; Match CVEs</button>
            <button className="ghost small" onClick={() => window.open(`${API_BASE}/api/findings/export.pdf?token=${token}`, "_blank")}><Download size={15} />PDF Report</button>
          </div>

          {/* Findings table */}
          <div className="panel">
            <div className="panel-title"><h2>Vulnerability Queue</h2><span>{displayed.length}{hasMore ? "+" : ""} findings</span></div>
            <div className="vuln-table">
              <div className="vuln-head">
                <span>CVE</span><span>Package</span><span>Asset</span>
                <span>Severity</span><span>CVSS</span><span>Risk</span>
                <span>Status</span><span>SLA</span><span>Assigned</span>
              </div>
              {displayed.length === 0 && <p className="muted" style={{ padding: 16 }}>No findings. Click "Scan &amp; Match CVEs" to detect vulnerabilities.</p>}
              {displayed.map(f => (
                <div className="vuln-row" key={f.id} onClick={() => setSelected(f)}>
                  <span className="mono">{f.cve}</span>
                  <span>{f.package_name}</span>
                  <span className="muted small">{f.asset_hostname ?? `asset #${f.asset_id}`}</span>
                  <span><span className={severityClass(f.severity)}>{f.severity}</span></span>
                  <span>{f.cvss}</span>
                  <span>
                    {f.risk_score != null
                      ? <span className="risk-badge" style={{ color: f.risk_score >= 80 ? "#dc2626" : f.risk_score >= 50 ? "#d97706" : "#16a34a" }}>{f.risk_score}</span>
                      : <span className="muted">—</span>}
                  </span>
                  <span><span className={`pill ${f.status === "Open" ? "critical" : f.status === "Remediated" ? "low" : "medium"}`}>{f.status}</span></span>
                  <span><SlaTag status={f.sla_status} /></span>
                  <span className="muted small">{f.assigned_to ?? "—"}</span>
                </div>
              ))}
            </div>
            {hasMore && (
              <div style={{ padding: "12px 16px", textAlign: "center", borderTop: "1px solid var(--border)" }}>
                <button className="ghost small" onClick={() => setLimit(l => l + 100)}>
                  Load more ({displayed.length} shown — there may be more)
                </button>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function SlaTag({ status }: { status?: string }) {
  if (!status || status === "none") return <span className="muted small">—</span>;
  const cls = status === "overdue" ? "critical" : status === "at-risk" ? "high" : "low";
  return <span className={`pill ${cls}`}>{status}</span>;
}

function FindingDetailPanel({ finding, token, onBack, showToast }: {
  finding: Finding; token: string; onBack: () => void;
  showToast: (m: string, t?: "success" | "error" | "info") => void;
}) {
  const [detail, setDetail] = React.useState<Finding>(finding);
  const [comments, setComments] = React.useState<{ id: number; author_email: string; body: string; created_at: string }[]>([]);
  const [commentText, setCommentText] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [form, setForm] = React.useState({ status: finding.status, assigned_to: finding.assigned_to ?? "", remediation_notes: finding.remediation_notes ?? "" });
  const [showExceptions, setShowExceptions] = React.useState(false);

  React.useEffect(() => {
    fetch(`${API_BASE}/api/vuln/findings/${finding.id}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(setDetail);
    fetch(`${API_BASE}/api/vuln/findings/${finding.id}/comments`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(setComments);
  }, [finding.id, token]);

  async function save() {
    setSaving(true);
    try {
      const updated = await apiFetch("PATCH", `/api/vuln/findings/${finding.id}`, token, form) as Finding;
      setDetail(updated);
      showToast("Finding updated");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  async function addComment() {
    if (!commentText.trim()) return;
    const c = await apiFetch("POST", `/api/vuln/findings/${finding.id}/comments`, token, { body: commentText }) as { id: number; author_email: string; body: string; created_at: string };
    setComments(prev => [...prev, c]);
    setCommentText("");
  }

  const cv = detail.cve_detail;

  return (
    <div>
      {showExceptions && <VulnExceptionModal token={token} finding={{ id: detail.id, cve: detail.cve }} onClose={() => setShowExceptions(false)} />}
      <div className="panel-title" style={{ marginBottom: 16 }}>
        <button className="ghost small" onClick={onBack}>← Back</button>
        <h2 className="mono">{detail.cve} — {detail.package_name}</h2>
        <span className={severityClass(detail.severity)}>{detail.severity}</span>
        <button className="ghost small" style={{ marginLeft: "auto" }} onClick={() => setShowExceptions(true)}><Scale size={14} />Exceptions</button>
      </div>

      <div className="grid two" style={{ gap: 16 }}>
        {/* Left — CVE info + lifecycle */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {/* CVE card */}
          <div className="panel">
            <div className="panel-title"><h2>CVE Detail</h2>{cv && <span className="muted small">from NVD</span>}</div>
            {cv ? (
              <div className="admin-form" style={{ gap: 12 }}>
                <div className="form-row">
                  <div><label className="muted small">CVSS v3</label><p style={{ fontWeight: 700, fontSize: 22, color: detail.cvss >= 9 ? "#dc2626" : detail.cvss >= 7 ? "#d97706" : "#16a34a" }}>{cv.cvss_v3 ?? detail.cvss}</p></div>
                  <div><label className="muted small">Risk Score (0–100)</label><p style={{ fontWeight: 700, fontSize: 22, color: (detail.risk_score ?? 0) >= 80 ? "#dc2626" : "#d97706" }}>{detail.risk_score ?? "—"}</p></div>
                  <div><label className="muted small">Vector</label><p className="mono small">{cv.vector_string ?? "—"}</p></div>
                </div>
                <label className="muted small">Description</label>
                <p style={{ color: "#374151", lineHeight: 1.6 }}>{cv.description || detail.description}</p>
                {cv.published_at && <p className="muted small">Published: {fmtDate(cv.published_at)}</p>}
              </div>
            ) : (
              <div>
                <p style={{ lineHeight: 1.6 }}>{detail.description}</p>
                <p className="muted small" style={{ marginTop: 8 }}>CVSS: {detail.cvss} · NVD data not yet loaded</p>
              </div>
            )}
          </div>

          {/* Asset info */}
          <div className="panel">
            <div className="panel-title"><h2>Affected Asset</h2></div>
            <div className="form-row">
              <div><label className="muted small">Hostname</label><p><strong>{detail.asset_hostname}</strong></p></div>
              <div><label className="muted small">Criticality</label><p><span className={severityClass(detail.asset_criticality ?? "")}>{detail.asset_criticality}</span></p></div>
              <div><label className="muted small">Environment</label><p>{detail.asset_environment}</p></div>
            </div>
          </div>
        </div>

        {/* Right — lifecycle management */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div className="panel">
            <div className="panel-title"><h2>Lifecycle</h2><SlaTag status={detail.sla_status} /></div>
            <div className="admin-form">
              <label>Status
                <select value={form.status} onChange={e => setForm(f => ({ ...f, status: e.target.value }))}>
                  {["Open","In Progress","Remediated","Verified","Accepted","False Positive"].map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </label>
              <label>Assigned To
                <input value={form.assigned_to} onChange={e => setForm(f => ({ ...f, assigned_to: e.target.value }))} placeholder="engineer@example.com" />
              </label>
              <label>Due Date<p className="muted small" style={{ margin: "2px 0 0" }}>{detail.due_date ? fmtDate(detail.due_date) : "Not set"}</p></label>
              <label>Remediation Notes
                <textarea rows={4} value={form.remediation_notes} onChange={e => setForm(f => ({ ...f, remediation_notes: e.target.value }))} placeholder="Steps taken, patch version, workaround..." />
              </label>
              {detail.remediated_at && <p className="muted small">Remediated: {fmtDate(detail.remediated_at)}</p>}
              {detail.verified_at && <p className="muted small">Verified: {fmtDate(detail.verified_at)}</p>}
              <div className="form-actions">
                <button className="primary" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</button>
              </div>
            </div>
          </div>

          {/* Comments */}
          <div className="panel">
            <div className="panel-title"><h2>Comments</h2><span>{comments.length}</span></div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10, marginBottom: 12 }}>
              {comments.map(c => (
                <div key={c.id} className="comment-bubble">
                  <div className="comment-meta"><strong>{c.author_email}</strong><span className="muted small">{fmtDate(c.created_at)}</span></div>
                  <p>{c.body}</p>
                </div>
              ))}
              {comments.length === 0 && <p className="muted small">No comments yet.</p>}
            </div>
            <div className="comment-input-row">
              <textarea rows={2} value={commentText} onChange={e => setCommentText(e.target.value)} placeholder="Add a comment…" />
              <button className="primary small" onClick={addComment}>Post</button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function RulesPanel({ rules, token, onChange }: { rules: Rule[]; token: string; onChange: () => void }) {
  const [name, setName] = React.useState("High memory utilization");
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);

  async function addRule() {
    await apiFetch("POST", "/api/rules", token, { name, source: "Telemetry", severity: "Medium", metric: "memory_percent", operator: ">=", threshold: 85, enabled: true });
    setName(""); onChange();
  }

  async function deleteRule(id: number) {
    if (!confirm("Delete this detection rule?")) return;
    try {
      await apiFetch("DELETE", `/api/rules/${id}`, token);
      onChange(); setToast({ msg: "Rule deleted", type: "success" });
    } catch (err: unknown) { setToast({ msg: err instanceof Error ? err.message : String(err), type: "error" }); }
  }

  return (
    <section className="grid two">
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel">
        <div className="panel-title"><h2>Detection rules</h2><span>{rules.length} rules</span></div>
        <div className="compact-list">{rules.map(r => (
          <p key={r.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <span><strong>{r.name}</strong> {r.metric} {r.operator} {r.threshold} | {r.severity}</span>
            <button className="ghost" style={{ padding: "2px 6px", color: "#dc2626" }} onClick={() => deleteRule(r.id)}><Trash2 size={13} /></button>
          </p>
        ))}</div>
      </div>
      <div className="panel action-panel">
        <h2>Create rule</h2>
        <input value={name} onChange={e => setName(e.target.value)} />
        <button className="primary" onClick={addRule}><ClipboardList size={17} />Add memory rule</button>
      </div>
    </section>
  );
}

function ReportsPanel({ report, incidents, token }: { report: Report; incidents: Incident[]; token: string }) {
  function exportFindings() { window.open(`${API_BASE}/api/findings/export.csv?token=${token}`, "_blank"); }
  function exportAlerts() { window.open(`${API_BASE}/api/alerts/export.csv?token=${token}`, "_blank"); }
  return (
    <div>
      <div className="panel-actions" style={{ marginBottom: 12 }}>
        <button className="primary" onClick={() => fetch(`${API_BASE}/api/findings/export.csv`, { headers: { Authorization: `Bearer ${token}` } }).then(r => r.blob()).then(b => { const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "findings.csv"; a.click(); })}><Download size={15} />Export Findings CSV</button>
        <button className="primary" onClick={() => fetch(`${API_BASE}/api/alerts/export.csv`, { headers: { Authorization: `Bearer ${token}` } }).then(r => r.blob()).then(b => { const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "alerts.csv"; a.click(); })}><Download size={15} />Export Alerts CSV</button>
      </div>
      <section className="grid two">
        <div className="panel">
          <div className="panel-title"><h2>Executive risk summary</h2><span>{report.top_risks.length} top risks</span></div>
          <div className="compact-list">{report.top_risks.map(r => <p key={r}>{r}</p>)}</div>
          {Object.keys(report.finding_count_by_severity).length > 0 && (
            <div style={{ marginTop: 12 }}>
              <p className="muted" style={{ marginBottom: 4, fontSize: 11 }}>Findings by severity</p>
              {Object.entries(report.finding_count_by_severity).map(([s, n]) => <p key={s}><span className={`pill ${s.toLowerCase()}`}>{s}</span> {n}</p>)}
            </div>
          )}
        </div>
        <div className="panel">
          <div className="panel-title"><h2>Recent incidents</h2><span>{incidents.length} records</span></div>
          <div className="compact-list">{incidents.slice(0, 10).map(i => <p key={i.id}><strong>{i.title}</strong> <span className={`pill ${i.severity.toLowerCase()}`}>{i.severity}</span> {i.status} · {i.owner}</p>)}</div>
        </div>
      </section>
    </div>
  );
}

// ── Phase 4: Observability ────────────────────────────────────────────────────

function ObservabilityView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

const LOG_LEVEL_COLORS: Record<string, string> = {
  DEBUG: "#64748b", INFO: "#2563eb", WARN: "#d97706", WARNING: "#d97706", ERROR: "#dc2626", CRITICAL: "#7c2d12",
};

function LevelBadge({ level }: { level: string }) {
  const color = LOG_LEVEL_COLORS[level] ?? "#64748b";
  return <span className="log-level-badge" style={{ background: color + "22", color, border: `1px solid ${color}44` }}>{level}</span>;
}

function LogExplorer({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function MetricsView({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function AlertRuleManager({ token, rules, series, showToast, onRefresh }: {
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

function DashboardsView({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

const WIDGET_SOURCES_BAR = ["findings_by_severity", "alerts_by_severity", "assets_by_criticality"];
const WIDGET_SOURCES_STAT = ["alerts_open", "assets_total", "findings_critical", "log_errors_1h", "metric_latest"];

function DashboardCanvas({ dashboard, token, isAdmin, editMode, onToggleEdit, onBack, onRefresh, showToast }: {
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

function WidgetRenderer({ widget }: { widget: Widget }) {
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

// ── CIS Compliance view ───────────────────────────────────────────────────────

function ComplianceView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function CisHostsPanel({ token, isAdmin, onAuditCreated, showToast, refresh, setRefresh }: {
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

function CisHostForm({ token, host, allHosts, onSave, onCancel }: {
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

function CisAuditHistoryPanel({ token, onSelect, refresh }: { token: string; onSelect: (id: number) => void; refresh: number }) {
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

function AuditDetailPanel({ auditId, token, onBack }: { auditId: number; token: string; onBack: () => void }) {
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

// ── Administration view ───────────────────────────────────────────────────────

function AdministrationView({ token, isSuperadmin }: { token: string; isSuperadmin: boolean }) {
  const [tab, setTab] = React.useState<"database" | "smtp" | "ldap" | "users" | "webhooks" | "api-keys" | "oidc" | "audit" | "mfa">("database");
  const { toast, show, clear } = useToast();

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div className="tab-bar" style={{ flexWrap: "wrap" }}>
        <button className={tab === "database" ? "tab active" : "tab"} onClick={() => setTab("database")}><Database size={16} />Database</button>
        <button className={tab === "smtp" ? "tab active" : "tab"} onClick={() => setTab("smtp")}><Mail size={16} />SMTP</button>
        <button className={tab === "ldap" ? "tab active" : "tab"} onClick={() => setTab("ldap")}><BookKey size={16} />LDAP</button>
        <button className={tab === "users" ? "tab active" : "tab"} onClick={() => setTab("users")}><Users size={16} />Users</button>
        <button className={tab === "webhooks" ? "tab active" : "tab"} onClick={() => setTab("webhooks")}><Globe size={16} />Webhooks</button>
        <button className={tab === "api-keys" ? "tab active" : "tab"} onClick={() => setTab("api-keys")}><KeyRound size={16} />API Keys</button>
        <button className={tab === "oidc" ? "tab active" : "tab"} onClick={() => setTab("oidc")}><Lock size={16} />SSO / OIDC</button>
        <button className={tab === "audit" ? "tab active" : "tab"} onClick={() => setTab("audit")}><ScrollText size={16} />Audit Log</button>
        <button className={tab === "mfa" ? "tab active" : "tab"} onClick={() => setTab("mfa")}><ShieldCheck size={16} />MFA Setup</button>
      </div>
      {tab === "database" && <DatabasePanel token={token} showToast={show} />}
      {tab === "smtp" && <SmtpPanel token={token} showToast={show} />}
      {tab === "ldap" && <LdapPanel token={token} showToast={show} />}
      {tab === "users" && <UsersPanel token={token} showToast={show} />}
      {tab === "webhooks" && <WebhooksPanel token={token} showToast={show} />}
      {tab === "api-keys" && <ApiKeysPanel token={token} showToast={show} />}
      {tab === "oidc" && <OidcPanel token={token} showToast={show} />}
      {tab === "audit" && <AuditLogPanel token={token} />}
      {tab === "mfa" && <MfaSetupPanel token={token} showToast={show} />}
    </div>
  );
}

function DatabasePanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [cfg, setCfg] = React.useState<DbConfig>({ host: "", port: 5432, name: "", user: "", password: "", ssl_mode: "", source: "default" });
  const [loading, setLoading] = React.useState(true);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    fetch(`${API_BASE}/api/admin/database`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(d => { setCfg({ ...d, password: "" }); setLoading(false); });
  }, [token]);

  const set = (k: keyof DbConfig) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setCfg(f => ({ ...f, [k]: k === "port" ? Number(e.target.value) : e.target.value }));

  async function test() {
    setTesting(true);
    try {
      const r = await apiFetch("POST", "/api/admin/database/test", token, cfg) as { ok: boolean; message: string };
      showToast(r.ok ? `✓ ${r.message}` : `✗ ${r.message}`, r.ok ? "success" : "error");
    } finally { setTesting(false); }
  }

  async function save() {
    setSaving(true);
    try {
      await apiFetch("PUT", "/api/admin/database", token, cfg);
      showToast("Saved. Restart the server for changes to take effect.", "info");
    } catch (e: unknown) {
      showToast(e instanceof Error ? e.message : String(e), "error");
    } finally { setSaving(false); }
  }

  async function resetOverride() {
    if (!confirm("Reset to default (.env) database config?")) return;
    await apiFetch("DELETE", "/api/admin/database/override", token);
    showToast("Reset to default. Restart required.", "info");
  }

  if (loading) return <p className="muted">Loading…</p>;
  return (
    <div className="panel form-panel">
      <div className="panel-title">
        <h2>Database Connection</h2>
        <span className={`pill ${cfg.source === "override" ? "amber" : "low"}`}>{cfg.source === "override" ? "Custom override" : "Default (.env)"}</span>
      </div>
      <div className="notice info-notice">Changes are saved to <code>db_config.json</code> and take effect after a server restart.</div>
      <div className="admin-form">
        <div className="form-row">
          <label>Host<input value={cfg.host} onChange={set("host")} placeholder="192.168.136.172" /></label>
          <label>Port<input type="number" value={cfg.port} onChange={set("port")} /></label>
        </div>
        <div className="form-row">
          <label>Database Name<input value={cfg.name} onChange={set("name")} placeholder="sectool" /></label>
          <label>Username<input value={cfg.user} onChange={set("user")} placeholder="sectool" /></label>
        </div>
        <label>Password<input type="password" value={cfg.password} onChange={set("password")} placeholder="(leave blank to keep current)" /></label>
        <label>SSL Mode<select value={cfg.ssl_mode} onChange={set("ssl_mode")}>
          <option value="">disabled</option>
          <option value="require">require</option>
          <option value="verify-ca">verify-ca</option>
          <option value="verify-full">verify-full</option>
        </select></label>
        <div className="form-actions">
          <button className="primary" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</button>
          <button className="primary" style={{ background: "#475569" }} onClick={test} disabled={testing}>{testing ? "Testing…" : "Test Connection"}</button>
          {cfg.source === "override" && <button className="ghost" onClick={resetOverride}>Reset to Default</button>}
        </div>
      </div>
    </div>
  );
}

function SmtpPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [form, setForm] = React.useState<SmtpConfig>({ smtp_host: "", smtp_port: 587, smtp_username: "", smtp_password: "", from_address: "", use_tls: true });
  const [testTo, setTestTo] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    fetch(`${API_BASE}/api/admin/smtp`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(d => { if (d) setForm({ ...d, smtp_password: "" }); setLoading(false); });
  }, [token]);

  const set = (k: keyof SmtpConfig) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm(f => ({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : k === "smtp_port" ? Number(e.target.value) : e.target.value }));

  async function save() {
    setSaving(true);
    try {
      await apiFetch("PUT", "/api/admin/smtp", token, form);
      showToast("SMTP config saved");
    } catch (e: unknown) {
      showToast(e instanceof Error ? e.message : String(e), "error");
    } finally { setSaving(false); }
  }

  async function testSmtp() {
    if (!testTo) { showToast("Enter a test email address", "error"); return; }
    try {
      await apiFetch("POST", "/api/admin/smtp/test", token, { to_address: testTo });
      showToast(`Test email sent to ${testTo}`);
    } catch (e: unknown) {
      showToast(e instanceof Error ? e.message : String(e), "error");
    }
  }

  if (loading) return <p className="muted">Loading…</p>;
  return (
    <div className="panel form-panel">
      <div className="panel-title"><h2>SMTP Configuration</h2></div>
      <div className="admin-form">
        <div className="form-row">
          <label>SMTP Host<input value={form.smtp_host} onChange={set("smtp_host")} placeholder="smtp.office365.com" /></label>
          <label>Port<input type="number" value={form.smtp_port} onChange={set("smtp_port")} /></label>
        </div>
        <div className="form-row">
          <label>Username<input value={form.smtp_username} onChange={set("smtp_username")} /></label>
          <label>Password<input type="password" value={form.smtp_password ?? ""} onChange={set("smtp_password")} placeholder="(leave blank to keep current)" /></label>
        </div>
        <label>From Address<input value={form.from_address} onChange={set("from_address")} placeholder="noreply@example.com" /></label>
        <label className="checkbox-label"><input type="checkbox" checked={form.use_tls} onChange={set("use_tls")} />Use STARTTLS</label>
        <div className="form-actions">
          <button className="primary" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</button>
        </div>
        <hr className="divider" />
        <h2>Send Test Email</h2>
        <div className="form-row">
          <label>Recipient<input value={testTo} onChange={e => setTestTo(e.target.value)} placeholder="you@example.com" /></label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button className="primary" onClick={testSmtp}><Mail size={15} />Send Test</button>
          </div>
        </div>
      </div>
    </div>
  );
}

function LdapPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [form, setForm] = React.useState({ enabled: false, server_uri: "", use_ssl: false, use_start_tls: false, verify_cert: true, bind_dn: "", bind_password: "", base_dn: "", user_search_filter: "(sAMAccountName={username})", user_dn_attribute: "distinguishedName", user_attr_email: "mail", user_attr_display_name: "displayName" });
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [lookupUser, setLookupUser] = React.useState("");

  React.useEffect(() => {
    fetch(`${API_BASE}/api/admin/ldap`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.json()).then(d => { if (d) setForm(f => ({ ...f, ...d, bind_password: "" })); setLoading(false); });
  }, [token]);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm(f => ({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value }));

  async function save() {
    setSaving(true);
    try { await apiFetch("PUT", "/api/admin/ldap", token, form); showToast("LDAP config saved"); }
    catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
    finally { setSaving(false); }
  }

  async function testBind() {
    try {
      const r = await apiFetch("POST", "/api/admin/ldap/test-bind", token, {}) as { ok: boolean; message: string };
      showToast(r.ok ? `✓ ${r.message}` : `✗ ${r.message}`, r.ok ? "success" : "error");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function testLookup() {
    try {
      const r = await apiFetch("POST", "/api/admin/ldap/test-lookup", token, { username: lookupUser }) as { ok: boolean; message: string };
      showToast(r.ok ? `✓ ${r.message}` : `✗ ${r.message}`, r.ok ? "success" : "error");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  if (loading) return <p className="muted">Loading…</p>;
  return (
    <div className="panel form-panel">
      <div className="panel-title"><h2>LDAP / Active Directory</h2></div>
      <div className="admin-form">
        <label className="checkbox-label"><input type="checkbox" checked={form.enabled} onChange={set("enabled")} />Enable LDAP authentication</label>
        <label>Server URI<input value={form.server_uri} onChange={set("server_uri")} placeholder="ldap://dc.example.com:389" /></label>
        <div className="form-row">
          <label className="checkbox-label"><input type="checkbox" checked={form.use_ssl} onChange={set("use_ssl")} />Use LDAPS (SSL)</label>
          <label className="checkbox-label"><input type="checkbox" checked={form.use_start_tls} onChange={set("use_start_tls")} />Use STARTTLS</label>
          <label className="checkbox-label"><input type="checkbox" checked={form.verify_cert} onChange={set("verify_cert")} />Verify certificate</label>
        </div>
        <div className="form-row">
          <label>Bind DN<input value={form.bind_dn} onChange={set("bind_dn")} placeholder="CN=svc-sectool,OU=Service,DC=example,DC=com" /></label>
          <label>Bind Password<input type="password" value={form.bind_password} onChange={set("bind_password")} placeholder="(leave blank to keep current)" /></label>
        </div>
        <label>Base DN<input value={form.base_dn} onChange={set("base_dn")} placeholder="DC=example,DC=com" /></label>
        <label>User Search Filter<input value={form.user_search_filter} onChange={set("user_search_filter")} /></label>
        <div className="form-row">
          <label>Email Attribute<input value={form.user_attr_email} onChange={set("user_attr_email")} /></label>
          <label>Display Name Attribute<input value={form.user_attr_display_name} onChange={set("user_attr_display_name")} /></label>
        </div>
        <div className="form-actions">
          <button className="primary" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</button>
          <button className="primary" style={{ background: "#475569" }} onClick={testBind}>Test Bind</button>
        </div>
        <hr className="divider" />
        <h2>Test User Lookup</h2>
        <div className="form-row">
          <label>Username<input value={lookupUser} onChange={e => setLookupUser(e.target.value)} placeholder="jsmith" /></label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button className="primary" onClick={testLookup}>Look up</button>
          </div>
        </div>
      </div>
    </div>
  );
}

function UsersPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const users = useApi<AdminUser[]>("/api/admin/users", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ email: "", full_name: "", role: "Analyst", password: "" });
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  async function createUser(ev: React.FormEvent) {
    ev.preventDefault(); setError(""); setSaving(true);
    try {
      await apiFetch("POST", "/api/admin/users", token, form);
      showToast("User created");
      setShowForm(false);
      setForm({ email: "", full_name: "", role: "Analyst", password: "" });
      setRefresh(v => v + 1);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally { setSaving(false); }
  }

  async function toggleActive(u: AdminUser) {
    try {
      await apiFetch("PATCH", `/api/admin/users/${u.id}`, token, { is_active: !u.is_active });
      showToast(`User ${!u.is_active ? "activated" : "deactivated"}`);
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function changeRole(u: AdminUser, role: string) {
    try {
      await apiFetch("PATCH", `/api/admin/users/${u.id}`, token, { role });
      showToast("Role updated");
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  return (
    <div>
      <div className="panel">
        <div className="panel-title">
          <h2>Users</h2>
          <button className="primary small" onClick={() => setShowForm(s => !s)}><Plus size={15} />New User</button>
        </div>
        {showForm && (
          <form onSubmit={createUser} className="admin-form" style={{ borderTop: "1px solid #e4e8ee", paddingTop: 16, marginBottom: 16 }}>
            <div className="form-row">
              <label>Email<input required value={form.email} onChange={set("email")} placeholder="user@example.com" /></label>
              <label>Full Name<input value={form.full_name} onChange={set("full_name")} placeholder="Jane Smith" /></label>
            </div>
            <div className="form-row">
              <label>Role<select value={form.role} onChange={set("role")}>
                <option value="Analyst">Analyst</option>
                <option value="Admin">Admin</option>
              </select></label>
              <label>Password<input required type="password" value={form.password} onChange={set("password")} /></label>
            </div>
            {error && <p className="form-error">{error}</p>}
            <div className="form-actions">
              <button type="submit" className="primary small" disabled={saving}>{saving ? "Creating…" : "Create User"}</button>
              <button type="button" className="ghost small" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </form>
        )}
        {users.loading ? <p className="muted">Loading…</p> : (
          <div className="users-table">
            <div className="users-head"><span>User</span><span>Role</span><span>Status</span><span>Actions</span></div>
            {users.data.map(u => (
              <div className="users-row" key={u.id}>
                <div><strong>{u.full_name || u.email}</strong><small className="muted">{u.email}</small></div>
                <select value={u.role} onChange={e => changeRole(u, e.target.value)} className="role-select">
                  <option value="Analyst">Analyst</option>
                  <option value="Admin">Admin</option>
                </select>
                <span className={`pill ${u.is_active ? "low" : "medium"}`}>{u.is_active ? "Active" : "Inactive"}</span>
                <button className="ghost small" onClick={() => toggleActive(u)}>{u.is_active ? "Deactivate" : "Activate"}</button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Phase 5: Enhanced Command Center ─────────────────────────────────────────

function CommandCenter({ token, overview, telemetry, alerts, chartData }: { token: string; overview: Overview; telemetry: Telemetry[]; alerts: Alert[]; chartData: { time: string; cpu: number; memory: number; disk: number }[] }) {
  const posture = useApi<PostureScore | null>("/api/enterprise/posture", null, token);

  const gradeColor = (g: string) => ({ A: "#16a34a", B: "#2563eb", C: "#d97706", D: "#ea580c", F: "#dc2626" }[g] ?? "#64748b");

  return (
    <>
      <section className="metrics">
        <MetricCard label="Assets" value={overview.total_assets} icon={<Boxes size={20} />} tone="teal" />
        <MetricCard label="Online agents" value={overview.online_agents} icon={<Activity size={20} />} tone="green" />
        <MetricCard label="Critical findings" value={overview.critical_findings} icon={<AlertTriangle size={20} />} tone="red" />
        <MetricCard label="Open alerts" value={overview.open_alerts} icon={<Siren size={20} />} tone="amber" />
        <MetricCard label="Open incidents" value={overview.open_incidents} icon={<ClipboardList size={20} />} tone="blue" />
        <MetricCard label="Software packages" value={overview.software_packages} icon={<Database size={20} />} tone="purple" />
      </section>

      {posture.data && (
        <section className="posture-row">
          <div className="posture-gauge">
            <div className="posture-score" style={{ borderColor: gradeColor(posture.data.grade) }}>
              <span className="posture-number" style={{ color: gradeColor(posture.data.grade) }}>{posture.data.total_score}</span>
              <span className="posture-grade" style={{ color: gradeColor(posture.data.grade) }}>{posture.data.grade}</span>
              <span className="posture-label">Security Posture</span>
            </div>
          </div>
          <div className="posture-components">
            {Object.entries(posture.data.components).map(([key, val]) => {
              const label = key.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
              const pct = Math.round(val / 25 * 100);
              const color = pct >= 80 ? "#16a34a" : pct >= 50 ? "#d97706" : "#dc2626";
              return (
                <div key={key} className="posture-component">
                  <div className="posture-comp-header">
                    <span>{label}</span>
                    <strong style={{ color }}>{val}/25</strong>
                  </div>
                  <div className="posture-bar-bg"><div className="posture-bar-fill" style={{ width: `${pct}%`, background: color }} /></div>
                </div>
              );
            })}
          </div>
          <div className="posture-details">
            <h3>Key Metrics</h3>
            {Object.entries(posture.data.details).map(([k, v]) => (
              <div key={k} className="posture-detail-row">
                <span>{k.replace(/_/g, " ")}</span>
                <strong>{typeof v === "number" ? (k.includes("pct") ? `${v}%` : v) : v}</strong>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="grid two">
        <div className="panel chart-panel">
          <div className="panel-title"><h2>Infrastructure telemetry</h2><span>{telemetry.length} samples</span></div>
          <ResponsiveContainer width="100%" height={260}>
            <AreaChart data={chartData} style={{ background: "transparent" }}>
              <defs>
                <linearGradient id="gradCpu" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00c8e0" stopOpacity={0.25} />
                  <stop offset="95%" stopColor="#00c8e0" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gradMem" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#20c870" stopOpacity={0.2} />
                  <stop offset="95%" stopColor="#20c870" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#0d2a40" vertical={false} />
              <XAxis dataKey="time" tickLine={false} axisLine={false} tick={{ fill: "#4a7a9a", fontSize: 10, fontFamily: "Courier New" }} />
              <YAxis tickLine={false} axisLine={false} width={34} tick={{ fill: "#4a7a9a", fontSize: 10, fontFamily: "Courier New" }} />
              <Tooltip contentStyle={{ background: "#0c1e30", border: "1px solid #1a4860", color: "#c0e0f0", fontSize: 11, fontFamily: "Courier New" }} />
              <Area type="monotone" dataKey="cpu" stroke="#00c8e0" fill="url(#gradCpu)" strokeWidth={1.5} dot={false} />
              <Area type="monotone" dataKey="memory" stroke="#20c870" fill="url(#gradMem)" strokeWidth={1.5} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <AlertPanel alerts={alerts} />
      </section>
    </>
  );
}

// ── Phase 5: GRC View ─────────────────────────────────────────────────────────

function GrcView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"overview" | "risks" | "policies" | "controls" | "audits" | "vendors" | "workflows" | "bcp" | "questionnaires" | "privacy" | "training" | "regulatory" | "contracts" | "kri" | "executive">("overview");
  const tabs: [typeof tab, string, React.ReactNode][] = [
    ["overview", "Overview", <BarChart3 size={15} />],
    ["risks", "Risk Register", <AlertTriangle size={15} />],
    ["policies", "Policies", <FileText size={15} />],
    ["controls", "Controls", <Shield size={15} />],
    ["audits", "Audits", <ClipboardCheck size={15} />],
    ["vendors", "Vendor Risk", <Building2 size={15} />],
    ["contracts", "Contracts", <ScrollText size={15} />],
    ["privacy", "Privacy", <UserCheck size={15} />],
    ["training", "Training", <GraduationCap size={15} />],
    ["regulatory", "Regulatory", <BookOpen size={15} />],
    ["kri", "KRI", <Bell size={15} />],
    ["executive", "Executive", <BarChartHorizontal size={15} />],
    ["workflows", "Workflows", <Workflow size={15} />],
    ["bcp", "BCP / DRP", <Ambulance size={15} />],
    ["questionnaires", "Questionnaires", <ClipboardList size={15} />],
  ];
  return (
    <div>
      <div className="tab-bar">
        {tabs.map(([id, label, icon]) => (
          <button key={id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>{icon}{label}</button>
        ))}
      </div>
      {tab === "overview" && <GrcOverviewTab token={token} />}
      {tab === "risks" && <GrcRisksTab token={token} isAdmin={isAdmin} />}
      {tab === "policies" && <GrcPoliciesTab token={token} isAdmin={isAdmin} />}
      {tab === "controls" && <GrcControlsTab token={token} isAdmin={isAdmin} />}
      {tab === "audits" && <GrcAuditsTab token={token} isAdmin={isAdmin} />}
      {tab === "vendors" && <GrcVendorsTab token={token} isAdmin={isAdmin} />}
      {tab === "contracts" && <ContractsTab token={token} isAdmin={isAdmin} />}
      {tab === "privacy" && <PrivacyTab token={token} isAdmin={isAdmin} />}
      {tab === "training" && <TrainingTab token={token} isAdmin={isAdmin} />}
      {tab === "regulatory" && <RegulatoryTab token={token} isAdmin={isAdmin} />}
      {tab === "kri" && <KriTab token={token} isAdmin={isAdmin} />}
      {tab === "executive" && <ExecutiveTab token={token} />}
      {tab === "workflows" && <WorkflowsTab token={token} isAdmin={isAdmin} />}
      {tab === "bcp" && <BcpTab token={token} isAdmin={isAdmin} />}
      {tab === "questionnaires" && <QuestionnairesTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

function GrcOverviewTab({ token }: { token: string }) {
  const ov = useApi<GrcOverview | null>("/api/grc/overview", null, token);
  const d = ov.data;
  if (ov.loading) return <p className="muted">Loading…</p>;
  if (!d) return <p className="muted">No data</p>;

  const riskColor = (score: number) => score >= 16 ? "#dc2626" : score >= 10 ? "#ea580c" : score >= 5 ? "#d97706" : "#16a34a";

  return (
    <div>
      <div className="obs-stats-row" style={{ gridTemplateColumns: "repeat(4, 1fr)" }}>
        <div className="obs-stat-card"><span>Open Risks</span><strong style={{ color: "#dc2626" }}>{d.risk_counts["Open"] ?? 0}</strong></div>
        <div className="obs-stat-card"><span>Approved Policies</span><strong style={{ color: "#16a34a" }}>{d.policy_counts["Approved"] ?? 0}</strong></div>
        <div className="obs-stat-card"><span>Open Audit Findings</span><strong style={{ color: "#d97706" }}>{d.open_audit_findings}</strong></div>
        <div className="obs-stat-card"><span>High-Risk Vendors</span><strong style={{ color: "#ea580c" }}>{d.high_risk_vendors}</strong></div>
      </div>

      <div className="grid two" style={{ marginTop: 20 }}>
        <div className="panel">
          <div className="panel-title"><h2>Framework Compliance</h2></div>
          {d.framework_compliance.map(fw => (
            <div key={fw.framework} style={{ marginBottom: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                <span style={{ fontWeight: 600 }}>{fw.framework}</span>
                <span style={{ color: fw.pct >= 75 ? "#16a34a" : fw.pct >= 50 ? "#d97706" : "#dc2626", fontWeight: 700 }}>{fw.pct}%</span>
              </div>
              <div className="posture-bar-bg">
                <div className="posture-bar-fill" style={{ width: `${fw.pct}%`, background: fw.pct >= 75 ? "#16a34a" : fw.pct >= 50 ? "#d97706" : "#dc2626" }} />
              </div>
              <small className="muted">{fw.implemented}/{fw.total} controls implemented</small>
            </div>
          ))}
        </div>

        <div className="panel">
          <div className="panel-title"><h2>Risk Heatmap (5×5)</h2></div>
          <div className="risk-heatmap">
            <div className="risk-heatmap-corner" />
            {[1,2,3,4,5].map(i => <div key={i} className="risk-heatmap-axis">{i}</div>)}
            {[5,4,3,2,1].map(lik => (
              <React.Fragment key={lik}>
                <div className="risk-heatmap-axis" style={{ fontStyle: "italic" }}>{lik}</div>
                {[1,2,3,4,5].map(imp => {
                  const cell = d.risk_heatmap.find(h => h.likelihood === lik && h.impact === imp);
                  const score = lik * imp;
                  const bg = score >= 16 ? "#fee2e2" : score >= 10 ? "#fed7aa" : score >= 5 ? "#fef9c3" : "#dcfce7";
                  const border = score >= 16 ? "#dc2626" : score >= 10 ? "#ea580c" : score >= 5 ? "#d97706" : "#16a34a";
                  return (
                    <div key={imp} className="risk-heatmap-cell" style={{ background: bg, border: `1px solid ${border}` }}>
                      {cell && cell.count > 0 ? <span style={{ color: riskColor(score), fontWeight: 700 }}>{cell.count}</span> : null}
                    </div>
                  );
                })}
              </React.Fragment>
            ))}
          </div>
          <div style={{ display: "flex", gap: 12, marginTop: 10, fontSize: 12 }}>
            {[["Critical", "#dc2626"], ["High", "#ea580c"], ["Medium", "#d97706"], ["Low", "#16a34a"]].map(([l, c]) => (
              <span key={l} style={{ display: "flex", alignItems: "center", gap: 4 }}><span style={{ width: 10, height: 10, borderRadius: 2, background: c, display: "inline-block" }} />{l}</span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function GrcRisksTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [reviewModal, setReviewModal] = React.useState<{ risk: GrcRisk; decision: "approved" | "rejected" } | null>(null);
  const [reviewNotes, setReviewNotes] = React.useState("");
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const risks = useApi<GrcRisk[]>("/api/grc/risks", [], token, refresh);
  const [form, setForm] = React.useState({ title: "", category: "Security", likelihood: 3, impact: 3, status: "Open", treatment: "", owner: "", description: "" });

  const CATEGORIES = ["Security", "Operational", "Compliance", "Financial", "Reputational"];
  const STATUSES = ["Open", "Accepted", "Mitigated", "Transferred", "Closed"];
  const TREATMENTS = ["", "Mitigate", "Accept", "Transfer", "Avoid"];

  const riskBand = (s: number) => s >= 16 ? "critical" : s >= 10 ? "high" : s >= 5 ? "medium" : "low";
  const treatmentBadge: Record<string, string> = { pending_approval: "medium", approved: "low", rejected: "critical" };

  async function create() {
    try {
      await apiFetch("POST", "/api/grc/risks", token, { ...form, likelihood: Number(form.likelihood), impact: Number(form.impact) });
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Risk created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function requestTreatment(r: GrcRisk) {
    try {
      await apiFetch("POST", `/api/grc/risks/${r.id}/request-treatment`, token, {});
      setRefresh(v => v + 1); setToast({ msg: "Treatment submitted for approval", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function submitReview() {
    if (!reviewModal) return;
    try {
      await apiFetch("POST", `/api/grc/risks/${reviewModal.risk.id}/review-treatment`, token, { decision: reviewModal.decision, notes: reviewNotes });
      setRefresh(v => v + 1); setReviewModal(null); setReviewNotes("");
      setToast({ msg: `Treatment ${reviewModal.decision}`, type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}

      {reviewModal && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", zIndex: 100, display: "flex", alignItems: "center", justifyContent: "center" }}>
          <div className="panel" style={{ width: 420, padding: 24 }}>
            <h3 style={{ marginBottom: 12 }}>{reviewModal.decision === "approved" ? "Approve" : "Reject"} Treatment</h3>
            <p className="muted" style={{ marginBottom: 12 }}>Risk: <strong>{reviewModal.risk.title}</strong> — Treatment: <strong>{reviewModal.risk.treatment}</strong></p>
            <label style={{ display: "block", marginBottom: 12 }}>
              Notes
              <textarea value={reviewNotes} onChange={e => setReviewNotes(e.target.value)} rows={3} style={{ width: "100%", marginTop: 4 }} placeholder="Optional review notes…" />
            </label>
            <div style={{ display: "flex", gap: 8 }}>
              <button className={reviewModal.decision === "approved" ? "primary" : "danger"} onClick={submitReview}>
                {reviewModal.decision === "approved" ? "Approve" : "Reject"}
              </button>
              <button className="ghost" onClick={() => { setReviewModal(null); setReviewNotes(""); }}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Risk</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Title<input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} placeholder="Risk title" /></label>
              <label>Category
                <select value={form.category} onChange={e => setForm(f => ({ ...f, category: e.target.value }))}>
                  {CATEGORIES.map(c => <option key={c}>{c}</option>)}
                </select>
              </label>
            </div>
            <div className="form-row">
              <label>Likelihood (1-5)<input type="number" min={1} max={5} value={form.likelihood} onChange={e => setForm(f => ({ ...f, likelihood: Number(e.target.value) }))} /></label>
              <label>Impact (1-5)<input type="number" min={1} max={5} value={form.impact} onChange={e => setForm(f => ({ ...f, impact: Number(e.target.value) }))} /></label>
              <label>Status
                <select value={form.status} onChange={e => setForm(f => ({ ...f, status: e.target.value }))}>
                  {STATUSES.map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
            </div>
            <div className="form-row">
              <label>Owner<input value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} /></label>
              <label>Treatment
                <select value={form.treatment} onChange={e => setForm(f => ({ ...f, treatment: e.target.value }))}>
                  {TREATMENTS.map(t => <option key={t} value={t}>{t || "— None —"}</option>)}
                </select>
              </label>
            </div>
            <label>Description<textarea value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} rows={2} /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Save</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Score</th><th>Title</th><th>Category</th><th>L×I</th><th>Status</th><th>Treatment</th><th>Owner</th><th></th></tr></thead>
          <tbody>
            {risks.data.map(r => (
              <React.Fragment key={r.id}>
                <tr className="edr-proc-row" style={{ cursor: "pointer" }} onClick={() => setExpanded(e => e === r.id ? null : r.id)}>
                  <td><span className={`pill ${riskBand(r.risk_score)}`}>{r.risk_score}</span></td>
                  <td style={{ fontWeight: 600 }}>{r.title}</td>
                  <td><span className="pill low">{r.category}</span></td>
                  <td>{r.likelihood}×{r.impact}</td>
                  <td><span className={`pill ${r.status === "Open" ? "critical" : r.status === "Mitigated" ? "low" : "medium"}`}>{r.status}</span></td>
                  <td>
                    {r.treatment ? (
                      <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <span className="pill low" style={{ fontSize: 11 }}>{r.treatment}</span>
                        {r.treatment_review_status && (
                          <span className={`pill ${treatmentBadge[r.treatment_review_status] ?? "medium"}`} style={{ fontSize: 10 }}>
                            {r.treatment_review_status.replace("_", " ")}
                          </span>
                        )}
                      </span>
                    ) : <span className="muted">—</span>}
                  </td>
                  <td className="muted">{r.owner ?? "—"}</td>
                  <td>{expanded === r.id ? <ChevronUp size={13} /> : <ChevronDown size={13} />}</td>
                </tr>
                {expanded === r.id && (
                  <tr>
                    <td colSpan={8} style={{ padding: 0 }}>
                      <div style={{ padding: "12px 16px", background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}>
                        {r.description && <p style={{ marginBottom: 8, fontSize: 13 }}>{r.description}</p>}
                        {r.treatment_plan && (
                          <div style={{ marginBottom: 10 }}>
                            <strong style={{ fontSize: 12 }}>Treatment Plan:</strong>
                            <p style={{ fontSize: 12, marginTop: 4, color: "var(--text-muted)" }}>{r.treatment_plan}</p>
                          </div>
                        )}
                        {r.treatment_review_status === "pending_approval" && (
                          <div style={{ background: "var(--surface-3,#f1f5f9)", borderRadius: 6, padding: "8px 12px", marginBottom: 10, fontSize: 12 }}>
                            <strong>Pending approval</strong> — requested by {r.treatment_requested_by}
                          </div>
                        )}
                        {r.treatment_review_status && r.treatment_review_status !== "pending_approval" && (
                          <div style={{ background: "var(--surface-3,#f1f5f9)", borderRadius: 6, padding: "8px 12px", marginBottom: 10, fontSize: 12 }}>
                            <strong>{r.treatment_review_status === "approved" ? "Approved" : "Rejected"}</strong> by {r.treatment_reviewed_by}
                            {r.treatment_reviewed_at && <span className="muted"> · {fmtDate(r.treatment_reviewed_at)}</span>}
                            {r.treatment_review_notes && <p style={{ marginTop: 4 }}>{r.treatment_review_notes}</p>}
                          </div>
                        )}
                        <div style={{ display: "flex", gap: 8 }}>
                          {r.treatment && !r.treatment_review_status && (
                            <button className="primary small" onClick={() => requestTreatment(r)}>Submit for Approval</button>
                          )}
                          {isAdmin && r.treatment_review_status === "pending_approval" && (
                            <>
                              <button className="primary small" onClick={() => { setReviewModal({ risk: r, decision: "approved" }); }}>Approve</button>
                              <button className="ghost small" style={{ color: "var(--danger,#ef4444)" }} onClick={() => { setReviewModal({ risk: r, decision: "rejected" }); }}>Reject</button>
                            </>
                          )}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
        {risks.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No risks recorded. Click "Add Risk" to begin.</p>}
      </div>
    </div>
  );
}

function GrcPoliciesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [selected, setSelected] = React.useState<GrcPolicy | null>(null);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const policies = useApi<GrcPolicy[]>("/api/grc/policies", [], token, refresh);
  const [form, setForm] = React.useState({ title: "", category: "Information Security", version: "1.0", status: "Draft", owner: "", content: "" });

  const CATEGORIES = ["Information Security", "Acceptable Use", "Data Classification", "Incident Response", "Business Continuity", "Change Management", "Access Control", "Vendor Management"];
  const STATUS_COLORS: Record<string, string> = { "Approved": "low", "Draft": "medium", "Under Review": "amber", "Archived": "high", "Expired": "critical" };

  async function create() {
    try {
      await apiFetch("POST", "/api/grc/policies", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Policy created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function approve(id: number) {
    if (!isAdmin) return;
    try {
      await apiFetch("POST", `/api/grc/policies/${id}/approve`, token, { approved_by: "Admin" });
      setRefresh(v => v + 1); setToast({ msg: "Policy approved", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  if (selected) {
    const [policySubtab, setPolicySubtab] = React.useState<"content" | "versions">("content");
    return (
      <div className="panel form-panel">
        <button className="ghost" onClick={() => setSelected(null)}>← Back to policies</button>
        <h2 style={{ marginTop: 12 }}>{selected.title}</h2>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
          <span className={`pill ${STATUS_COLORS[selected.status] ?? "medium"}`}>{selected.status}</span>
          <span className="pill low">{selected.category}</span>
          <span className="pill low">v{selected.version}</span>
          {selected.owner && <span className="muted">Owner: {selected.owner}</span>}
        </div>
        <div className="tab-bar" style={{ marginBottom: 12 }}>
          <button className={policySubtab === "content" ? "active" : ""} onClick={() => setPolicySubtab("content")}><FileText size={14} />Content</button>
          <button className={policySubtab === "versions" ? "active" : ""} onClick={() => setPolicySubtab("versions")}><GitBranch size={14} />Version History</button>
        </div>
        {policySubtab === "content" && <>
          {selected.status !== "Approved" && isAdmin && (
            <button className="primary" style={{ marginBottom: 16 }} onClick={() => approve(selected.id)}>Approve Policy</button>
          )}
          <div className="grc-policy-content">{selected.content ?? <em className="muted">No content.</em>}</div>
          {selected.approved_by && <p className="muted" style={{ marginTop: 12 }}>Approved by {selected.approved_by} on {fmtDate(selected.approved_at)}</p>}
        </>}
        {policySubtab === "versions" && <PolicyVersionsPanel token={token} policyId={selected.id} policyTitle={selected.title} />}
      </div>
    );
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Policy</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Title<input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} /></label>
              <label>Category
                <select value={form.category} onChange={e => setForm(f => ({ ...f, category: e.target.value }))}>
                  {CATEGORIES.map(c => <option key={c}>{c}</option>)}
                </select>
              </label>
              <label>Version<input value={form.version} onChange={e => setForm(f => ({ ...f, version: e.target.value }))} /></label>
            </div>
            <label>Owner<input value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} /></label>
            <label>Policy Content (Markdown)<textarea value={form.content} onChange={e => setForm(f => ({ ...f, content: e.target.value }))} rows={6} placeholder="## Purpose&#10;...&#10;## Scope&#10;...&#10;## Policy&#10;..." /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Save</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="grc-policy-grid">
        {policies.data.map(p => (
          <div key={p.id} className="grc-policy-card" onClick={() => setSelected(p)}>
            <div className="grc-policy-card-header">
              <span className={`pill ${STATUS_COLORS[p.status] ?? "medium"}`}>{p.status}</span>
              <span className="muted" style={{ fontSize: 12 }}>v{p.version}</span>
            </div>
            <h3>{p.title}</h3>
            <p className="muted">{p.category}</p>
            {p.owner && <small className="muted">Owner: {p.owner}</small>}
            {p.review_date && <small className="muted" style={{ display: "block" }}>Review: {fmtDate(p.review_date)}</small>}
          </div>
        ))}
        {policies.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No policies yet.</p>}
      </div>
    </div>
  );
}

function GrcControlsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const frameworks = useApi<GrcFramework[]>("/api/grc/frameworks", [], token);
  const [selectedFw, setSelectedFw] = React.useState<GrcFramework | null>(null);
  const [refresh, setRefresh] = React.useState(0);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const [expandedControl, setExpandedControl] = React.useState<string | null>(null);

  const fwPath = selectedFw ? `/api/grc/frameworks/${selectedFw.id}/controls` : "";
  const controls = useApi<GrcControl[]>(fwPath, [], token, refresh);
  const stats = useApi<FrameworkStats | null>(selectedFw ? `/api/grc/frameworks/${selectedFw.id}/stats` : "", null, token, refresh);

  const STATUS_OPTS = ["Not Started", "In Progress", "Implemented", "Not Applicable"];
  const STATUS_COLOR: Record<string, string> = { "Implemented": "low", "In Progress": "medium", "Not Started": "high", "Not Applicable": "critical" };

  async function updateStatus(ctrl: GrcControl, status: string) {
    try {
      await apiFetch("PATCH", `/api/grc/frameworks/${selectedFw!.id}/controls/${ctrl.control_ref}`, token, { status });
      setRefresh(v => v + 1);
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  if (!selectedFw) {
    return (
      <div>
        <h3 style={{ marginBottom: 16 }}>Select a control framework</h3>
        <div className="grc-fw-grid">
          {frameworks.data.map(fw => (
            <div key={fw.id} className="grc-fw-card" onClick={() => setSelectedFw(fw)}>
              <div className="grc-fw-name">{fw.name}</div>
              <div className="muted">{fw.description}</div>
              <div style={{ marginTop: 8, fontSize: 12, color: "#64748b" }}>{fw.control_count} controls · v{fw.version}</div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  const groupedControls: Record<string, GrcControl[]> = {};
  for (const c of controls.data) {
    if (!groupedControls[c.domain]) groupedControls[c.domain] = [];
    groupedControls[c.domain].push(c);
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 16 }}>
        <button className="ghost" onClick={() => setSelectedFw(null)}>← Frameworks</button>
        <h2>{selectedFw.name} Controls</h2>
        {stats.data && (
          <div style={{ display: "flex", gap: 12, marginLeft: "auto", fontSize: 13 }}>
            <span style={{ color: "#16a34a" }}>✓ {stats.data.implemented} implemented</span>
            <span style={{ color: "#d97706" }}>⋯ {stats.data.in_progress} in progress</span>
            <span style={{ color: "#dc2626" }}>○ {stats.data.not_started} not started</span>
            <strong style={{ color: stats.data.compliance_pct >= 75 ? "#16a34a" : "#d97706" }}>{stats.data.compliance_pct}% compliant</strong>
          </div>
        )}
      </div>
      {Object.entries(groupedControls).map(([domain, ctrls]) => (
        <div key={domain} className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-title"><h2>{domain}</h2><span>{ctrls.length} controls</span></div>
          <table className="edr-proc-table">
            <thead><tr className="edr-proc-head"><th>Ref</th><th>Title</th><th>Status</th><th>Owner</th><th>Test</th></tr></thead>
            <tbody>
              {ctrls.map(c => (
                <React.Fragment key={c.id}>
                  <tr className="edr-proc-row" style={{ cursor: "pointer" }} onClick={() => setExpandedControl(expandedControl === c.control_ref ? null : c.control_ref)}>
                    <td><code style={{ fontSize: 12 }}>{c.control_ref}</code></td>
                    <td>{c.title}</td>
                    <td>
                      <select className={`pill ${STATUS_COLOR[c.status] ?? "medium"}`} value={c.status} onChange={e => { e.stopPropagation(); updateStatus(c, e.target.value); }} style={{ border: "none", background: "transparent", cursor: "pointer", fontWeight: 600, fontSize: 11 }}>
                        {STATUS_OPTS.map(s => <option key={s} value={s}>{s}</option>)}
                      </select>
                    </td>
                    <td className="muted">{c.owner ?? "—"}</td>
                    <td>
                      {c.test_result && <span className={`pill ${c.test_result === "Pass" ? "low" : c.test_result === "Fail" ? "critical" : "medium"}`}>{c.test_result}</span>}
                    </td>
                  </tr>
                  {expandedControl === c.control_ref && (
                    <tr><td colSpan={5} style={{ padding: "8px 16px", background: "var(--surface-2)" }}>
                      <EvidencePanel token={token} controlRef={c.control_ref} />
                    </td></tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}

function GrcAuditsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [selected, setSelected] = React.useState<GrcAudit | null>(null);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const audits = useApi<GrcAudit[]>("/api/grc/audits", [], token, refresh);
  const frameworks = useApi<GrcFramework[]>("/api/grc/frameworks", [], token);
  const [form, setForm] = React.useState({ name: "", audit_type: "Internal", framework_id: "", lead_auditor: "", scope: "" });

  async function create() {
    try {
      await apiFetch("POST", "/api/grc/audits", token, { ...form, framework_id: form.framework_id ? Number(form.framework_id) : undefined });
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Audit created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function deleteAudit(e: React.MouseEvent, id: number) {
    e.stopPropagation();
    if (!confirm("Delete this audit and all its findings?")) return;
    try {
      await apiFetch("DELETE", `/api/grc/audits/${id}`, token);
      setRefresh(v => v + 1); setToast({ msg: "Audit deleted", type: "success" });
    } catch (err: unknown) { setToast({ msg: err instanceof Error ? err.message : String(err), type: "error" }); }
  }

  const STATUS_COLOR: Record<string, string> = { "Planned": "medium", "In Progress": "amber", "Completed": "low", "Cancelled": "high" };

  if (selected) {
    return <GrcAuditDetailPanel token={token} isAdmin={isAdmin} audit={selected} onBack={() => { setSelected(null); setRefresh(v => v + 1); }} />;
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Audit</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Audit Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Type<select value={form.audit_type} onChange={e => setForm(f => ({ ...f, audit_type: e.target.value }))}>{["Internal","External","Gap Assessment","Certification"].map(t => <option key={t}>{t}</option>)}</select></label>
            </div>
            <div className="form-row">
              <label>Framework<select value={form.framework_id} onChange={e => setForm(f => ({ ...f, framework_id: e.target.value }))}>
                <option value="">— None —</option>
                {frameworks.data.map(fw => <option key={fw.id} value={fw.id}>{fw.name}</option>)}
              </select></label>
              <label>Lead Auditor<input value={form.lead_auditor} onChange={e => setForm(f => ({ ...f, lead_auditor: e.target.value }))} /></label>
            </div>
            <label>Scope<textarea value={form.scope} onChange={e => setForm(f => ({ ...f, scope: e.target.value }))} rows={2} /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Name</th><th>Type</th><th>Framework</th><th>Status</th><th>Findings</th><th>Lead</th><th></th></tr></thead>
          <tbody>
            {audits.data.map(a => (
              <tr key={a.id} className="edr-proc-row" style={{ cursor: "pointer" }} onClick={() => setSelected(a)}>
                <td style={{ fontWeight: 600 }}>{a.name}</td>
                <td><span className="pill low">{a.audit_type}</span></td>
                <td className="muted">{a.framework_name ?? "—"}</td>
                <td><span className={`pill ${STATUS_COLOR[a.status] ?? "medium"}`}>{a.status}</span></td>
                <td>{a.open_findings > 0 ? <span className="pill critical">{a.open_findings} open</span> : <span className="pill low">{a.finding_count} total</span>}</td>
                <td className="muted">{a.lead_auditor ?? "—"}</td>
                <td>{isAdmin && <button className="ghost" style={{ color: "#dc2626" }} onClick={e => deleteAudit(e, a.id)}><Trash2 size={13} /></button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {audits.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No audits yet.</p>}
      </div>
    </div>
  );
}

function GrcAuditDetailPanel({ token, isAdmin, audit, onBack }: { token: string; isAdmin: boolean; audit: GrcAudit; onBack: () => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const findings = useApi<GrcAuditFinding[]>(`/api/grc/audits/${audit.id}/findings`, [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ title: "", severity: "Medium", description: "", recommendation: "", status: "Open" });
  const { toast, show, clear } = useToast();

  async function addFinding() {
    try {
      await apiFetch("POST", `/api/grc/audits/${audit.id}/findings`, token, form);
      show("Finding added", "success"); setShowForm(false); setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function updateFinding(id: number, status: string) {
    try {
      await apiFetch("PATCH", `/api/grc/audits/${audit.id}/findings/${id}`, token, { status });
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const SEV_COLOR: Record<string, string> = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
  const STA_COLOR: Record<string, string> = { Open: "critical", Remediated: "low", Accepted: "medium", "Risk Accepted": "medium" };

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 16 }}>
        <button className="ghost small" onClick={onBack}>← Audits</button>
        <h2 style={{ margin: 0 }}>{audit.name}</h2>
        <span className="pill low">{audit.audit_type}</span>
        {audit.framework_name && <span className="pill medium">{audit.framework_name}</span>}
        <a href={`${typeof window !== "undefined" ? window.location.origin : ""}/api/grc/audits/${audit.id}/export.pdf`} target="_blank" rel="noreferrer">
          <button className="ghost small"><FileText size={13} />Export PDF</button>
        </a>
      </div>
      {audit.scope && <p className="muted" style={{ marginBottom: 16, fontSize: 13 }}><strong>Scope:</strong> {audit.scope}</p>}
      <div className="panel-actions">
        {isAdmin && <button className="primary small" onClick={() => setShowForm(s => !s)}><Plus size={14} />Add Finding</button>}
      </div>
      {showForm && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Title<input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} /></label>
              <label>Severity
                <select value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
                  {["Critical","High","Medium","Low"].map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
            </div>
            <label>Description<textarea rows={2} value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} /></label>
            <label>Recommendation<textarea rows={2} value={form.recommendation} onChange={e => setForm(f => ({ ...f, recommendation: e.target.value }))} /></label>
            <div className="form-actions">
              <button className="primary" onClick={addFinding}>Add</button>
              <button className="ghost" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
      <div className="panel">
        {findings.loading ? <p className="muted">Loading…</p> : findings.data.length === 0 ? (
          <p className="muted" style={{ textAlign: "center", padding: 24 }}>No findings for this audit.</p>
        ) : (
          <table className="edr-proc-table">
            <thead><tr className="edr-proc-head"><th>Finding</th><th>Severity</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              {findings.data.map(f => (
                <tr key={f.id} className="edr-proc-row">
                  <td>
                    <strong style={{ fontSize: 13 }}>{f.title}</strong>
                    {f.description && <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>{f.description}</div>}
                  </td>
                  <td><span className={`pill ${SEV_COLOR[f.severity] ?? "medium"}`}>{f.severity}</span></td>
                  <td><span className={`pill ${STA_COLOR[f.status] ?? "medium"}`}>{f.status}</span></td>
                  <td>
                    {isAdmin && f.status === "Open" && (
                      <select className="filter-select" style={{ fontSize: 11, padding: "2px 4px" }}
                        value={f.status} onChange={e => updateFinding(f.id, e.target.value)}>
                        {["Open","Remediated","Accepted","Risk Accepted"].map(s => <option key={s}>{s}</option>)}
                      </select>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function GrcVendorsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const vendors = useApi<GrcVendor[]>("/api/grc/vendors", [], token, refresh);
  const [form, setForm] = React.useState({ name: "", category: "SaaS", data_access_level: "Medium", criticality: "Medium", contact_name: "", contact_email: "", website: "" });

  const RISK_COLOR: Record<string, string> = { "Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "None": "low" };

  async function create() {
    try {
      await apiFetch("POST", "/api/grc/vendors", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Vendor added", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function deleteVendor(id: number) {
    if (!confirm("Delete this vendor and all assessments?")) return;
    try {
      await apiFetch("DELETE", `/api/grc/vendors/${id}`, token);
      setRefresh(v => v + 1); setToast({ msg: "Vendor deleted", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Vendor</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Vendor Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Category<select value={form.category} onChange={e => setForm(f => ({ ...f, category: e.target.value }))}>{["SaaS","Infrastructure","Professional Services","Hardware","Other"].map(c => <option key={c}>{c}</option>)}</select></label>
            </div>
            <div className="form-row">
              <label>Data Access<select value={form.data_access_level} onChange={e => setForm(f => ({ ...f, data_access_level: e.target.value }))}>{["None","Low","Medium","High","Critical"].map(l => <option key={l}>{l}</option>)}</select></label>
              <label>Criticality<select value={form.criticality} onChange={e => setForm(f => ({ ...f, criticality: e.target.value }))}>{["Low","Medium","High","Critical"].map(l => <option key={l}>{l}</option>)}</select></label>
              <label>Website<input value={form.website} onChange={e => setForm(f => ({ ...f, website: e.target.value }))} placeholder="https://..." /></label>
            </div>
            <div className="form-row">
              <label>Contact Name<input value={form.contact_name} onChange={e => setForm(f => ({ ...f, contact_name: e.target.value }))} /></label>
              <label>Contact Email<input value={form.contact_email} onChange={e => setForm(f => ({ ...f, contact_email: e.target.value }))} /></label>
            </div>
            <div className="form-actions"><button className="primary" onClick={create}>Add</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="grc-vendor-grid">
        {vendors.data.map(v => (
          <div key={v.id} className="grc-vendor-card">
            <div className="grc-vendor-header">
              <span className="grc-vendor-name">{v.name}</span>
              <span className={`pill ${RISK_COLOR[v.data_access_level] ?? "medium"}`}>{v.data_access_level} Access</span>
            </div>
            <div className="grc-vendor-meta">
              <span className="pill low">{v.category}</span>
              <span className={`pill ${v.status === "Active" ? "low" : "medium"}`}>{v.status}</span>
            </div>
            {v.risk_score !== null && v.risk_score !== undefined && (
              <div className="grc-vendor-risk">Risk score: <strong style={{ color: v.risk_score >= 60 ? "#dc2626" : v.risk_score >= 30 ? "#d97706" : "#16a34a" }}>{v.risk_score}</strong></div>
            )}
            <div className="grc-vendor-contact muted">{v.contact_email ?? v.website ?? ""}</div>
            {v.assessment_count > 0 && <small className="muted">{v.assessment_count} assessment(s)</small>}
            {isAdmin && <button className="ghost" style={{ marginTop: 8, color: "#dc2626", fontSize: 12 }} onClick={() => deleteVendor(v.id)}><Trash2 size={13} />Delete</button>}
          </div>
        ))}
        {vendors.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No vendors yet.</p>}
      </div>
    </div>
  );
}

// ── Phase 5: Threat Intelligence View ────────────────────────────────────────

function ThreatIntelView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function MitreCoverageTab({ token }: { token: string }) {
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

function ThreatFeedsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function SloTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function SyntheticsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function PatchTab({ token }: { token: string }) {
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

function PlaybooksTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

// ── Enterprise View ───────────────────────────────────────────────────────────

function EnterpriseView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function AssetDiscoveryTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

// ── Incidents View ────────────────────────────────────────────────────────────

function IncidentsView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [showForm, setShowForm] = React.useState(false);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const incidents = useApi<Incident[]>("/api/incidents", [], token, refresh);
  const [filter, setFilter] = React.useState<"all" | "Open" | "In Progress" | "Resolved" | "Closed">("all");
  const [form, setForm] = React.useState({ title: "", severity: "Medium", status: "Open", owner: "SOC", summary: "" });

  const filtered = filter === "all" ? incidents.data : incidents.data.filter(i => i.status === filter);

  async function create() {
    try {
      await apiFetch("POST", "/api/incidents", token, form);
      setRefresh(v => v + 1); setShowForm(false); setToast({ msg: "Incident created", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  if (selected !== null) {
    const inc = incidents.data.find(i => i.id === selected);
    if (inc) return <IncidentDetailView incident={inc} token={token} onBack={() => { setSelected(null); setRefresh(v => v + 1); }} />;
  }

  const SEV_COLORS: Record<string, string> = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
  const STATUS_COLORS: Record<string, string> = { Open: "critical", "In Progress": "amber", Resolved: "low", Closed: "low" };

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <div className="panel-actions">
        <div className="tab-bar" style={{ margin: 0, borderBottom: "none" }}>
          {(["all", "Open", "In Progress", "Resolved", "Closed"] as const).map(s => (
            <button key={s} className={filter === s ? "tab active" : "tab"} onClick={() => setFilter(s)}>{s === "all" ? "All" : s}</button>
          ))}
        </div>
        <div style={{ flex: 1 }} />
        <button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />New Incident</button>
      </div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Title<input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} /></label>
              <label>Severity<select value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>{["Critical","High","Medium","Low"].map(s => <option key={s}>{s}</option>)}</select></label>
            </div>
            <div className="form-row">
              <label>Owner<input value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} /></label>
              <label>Status<select value={form.status} onChange={e => setForm(f => ({ ...f, status: e.target.value }))}>{["Open","In Progress","Resolved","Closed"].map(s => <option key={s}>{s}</option>)}</select></label>
            </div>
            <label>Summary<textarea value={form.summary} onChange={e => setForm(f => ({ ...f, summary: e.target.value }))} rows={3} /></label>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Title</th><th>Severity</th><th>Status</th><th>Owner</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {filtered.map(inc => (
              <tr key={inc.id} className="edr-proc-row">
                <td style={{ fontWeight: 600 }}>{inc.title}</td>
                <td><span className={`pill ${SEV_COLORS[inc.severity] ?? "medium"}`}>{inc.severity}</span></td>
                <td><span className={`pill ${STATUS_COLORS[inc.status] ?? "medium"}`}>{inc.status}</span></td>
                <td>{inc.owner}</td>
                <td className="muted">{fmtDate(inc.created_at)}</td>
                <td><button className="ghost" onClick={() => setSelected(inc.id)}><Eye size={13} />View</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No incidents found.</p>}
      </div>
    </div>
  );
}

function IncidentDetailView({ incident, token, onBack }: { incident: Incident; token: string; onBack: () => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [toast, setToast] = React.useState<{ msg: string; type: "success" | "error" } | null>(null);
  const timeline = useApi<IncidentTimelineEntry[]>(`/api/incidents/${incident.id}/timeline`, [], token, refresh);
  const [edit, setEdit] = React.useState({ status: incident.status, severity: incident.severity, owner: incident.owner });
  const [note, setNote] = React.useState("");
  const [noteType, setNoteType] = React.useState("note");

  async function saveEdit() {
    try {
      await apiFetch("PATCH", `/api/incidents/${incident.id}`, token, edit);
      setToast({ msg: "Incident updated", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  async function addNote() {
    if (!note.trim()) return;
    try {
      await apiFetch("POST", `/api/incidents/${incident.id}/timeline`, token, { event_type: noteType, body: note });
      setNote(""); setRefresh(v => v + 1); setToast({ msg: "Entry added", type: "success" });
    } catch (e: unknown) { setToast({ msg: e instanceof Error ? e.message : String(e), type: "error" }); }
  }

  const EVENT_COLORS: Record<string, string> = { note: "#2563eb", status_change: "#d97706", escalation: "#dc2626", action: "#7c3aed", resolution: "#16a34a" };

  return (
    <div>
      {toast && <Toast message={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
      <button className="ghost" style={{ marginBottom: 12 }} onClick={onBack}>← Back to Incidents</button>
      <div className="grid two" style={{ display: "grid", gap: 16, gridTemplateColumns: "1fr 1fr" }}>
        <div className="panel">
          <div className="panel-title"><h2>{incident.title}</h2></div>
          <p className="muted" style={{ marginBottom: 12 }}>{incident.summary}</p>
          <div className="admin-form">
            <div className="form-row">
              <label>Status
                <select value={edit.status} onChange={e => setEdit(s => ({ ...s, status: e.target.value }))}>
                  {["Open","In Progress","Resolved","Closed"].map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
              <label>Severity
                <select value={edit.severity} onChange={e => setEdit(s => ({ ...s, severity: e.target.value }))}>
                  {["Critical","High","Medium","Low"].map(s => <option key={s}>{s}</option>)}
                </select>
              </label>
            </div>
            <label>Owner<input value={edit.owner} onChange={e => setEdit(s => ({ ...s, owner: e.target.value }))} /></label>
            <div className="form-actions"><button className="primary" onClick={saveEdit}>Save Changes</button></div>
          </div>
        </div>
        <div className="panel">
          <div className="panel-title"><h2>Add Timeline Entry</h2></div>
          <div className="admin-form">
            <label>Type
              <select value={noteType} onChange={e => setNoteType(e.target.value)}>
                {["note","status_change","escalation","action","resolution"].map(t => <option key={t}>{t}</option>)}
              </select>
            </label>
            <label>Entry<textarea value={note} onChange={e => setNote(e.target.value)} rows={3} placeholder="Describe what happened, actions taken, or findings…" /></label>
            <div className="form-actions"><button className="primary" onClick={addNote}>Add Entry</button></div>
          </div>
        </div>
      </div>
      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-title"><h2>Timeline</h2><span>{timeline.data.length} entries</span></div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "8px 0" }}>
          {timeline.data.map(entry => (
            <div key={entry.id} style={{ display: "flex", gap: 12, padding: "10px 16px", borderLeft: `3px solid ${EVENT_COLORS[entry.event_type] ?? "#94a3b8"}`, background: "rgba(255,255,255,0.02)", borderRadius: "0 6px 6px 0" }}>
              <div style={{ flex: 1 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
                  <span style={{ fontSize: 11, fontWeight: 700, color: EVENT_COLORS[entry.event_type] ?? "#94a3b8", textTransform: "uppercase" }}>{entry.event_type}</span>
                  <span className="muted" style={{ fontSize: 11 }}>by {entry.author_email}</span>
                  <span className="muted" style={{ fontSize: 11, marginLeft: "auto" }}>{fmtDate(entry.created_at)}</span>
                </div>
                <p style={{ margin: 0, fontSize: 13 }}>{entry.body}</p>
              </div>
            </div>
          ))}
          {timeline.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 16 }}>No timeline entries yet.</p>}
        </div>
      </div>
    </div>
  );
}

// ── Webhooks Panel ────────────────────────────────────────────────────────────

function WebhooksPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const [showForm, setShowForm] = React.useState(false);
  const hooks = useApi<WebhookConfig[]>("/api/admin/webhooks", [], token, refresh);
  const [form, setForm] = React.useState({ name: "Slack", url: "", secret: "", enabled: true, notify_critical: true, notify_high: true, notify_medium: false });

  async function create() {
    try {
      await apiFetch("POST", "/api/admin/webhooks", token, form);
      setRefresh(v => v + 1); setShowForm(false); showToast("Webhook created");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function toggle(hook: WebhookConfig) {
    try {
      await apiFetch("PUT", `/api/admin/webhooks/${hook.id}`, token, { enabled: !hook.enabled });
      setRefresh(v => v + 1);
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  async function remove(id: number) {
    try {
      await apiFetch("DELETE", `/api/admin/webhooks/${id}`, token);
      setRefresh(v => v + 1); showToast("Webhook deleted");
    } catch (e: unknown) { showToast(e instanceof Error ? e.message : String(e), "error"); }
  }

  return (
    <div>
      <div className="panel-actions"><button className="primary" onClick={() => setShowForm(s => !s)}><Plus size={15} />Add Webhook</button></div>
      {showForm && (
        <div className="panel form-panel" style={{ marginBottom: 16 }}>
          <div className="admin-form">
            <div className="form-row">
              <label>Name<input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} /></label>
              <label>Webhook URL<input value={form.url} onChange={e => setForm(f => ({ ...f, url: e.target.value }))} placeholder="https://hooks.slack.com/..." /></label>
            </div>
            <label>Secret / Bearer Token (optional)<input value={form.secret} onChange={e => setForm(f => ({ ...f, secret: e.target.value }))} /></label>
            <div className="form-row">
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_critical} onChange={e => setForm(f => ({ ...f, notify_critical: e.target.checked }))} /> Notify Critical</label>
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_high} onChange={e => setForm(f => ({ ...f, notify_high: e.target.checked }))} /> Notify High</label>
              <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><input type="checkbox" checked={form.notify_medium} onChange={e => setForm(f => ({ ...f, notify_medium: e.target.checked }))} /> Notify Medium</label>
            </div>
            <div className="form-actions"><button className="primary" onClick={create}>Create</button><button onClick={() => setShowForm(false)}>Cancel</button></div>
          </div>
        </div>
      )}
      <div className="panel">
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Name</th><th>URL</th><th>Triggers</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {hooks.data.map(h => (
              <tr key={h.id} className="edr-proc-row">
                <td style={{ fontWeight: 600 }}>{h.name}</td>
                <td className="muted" style={{ fontSize: 12, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis" }}>{h.url}</td>
                <td style={{ fontSize: 12 }}>{[h.notify_critical && "Critical", h.notify_high && "High", h.notify_medium && "Medium"].filter(Boolean).join(", ")}</td>
                <td><span className={`pill ${h.enabled ? "low" : "medium"}`}>{h.enabled ? "Active" : "Disabled"}</span></td>
                <td style={{ display: "flex", gap: 6 }}>
                  <button className="ghost" onClick={() => toggle(h)}>{h.enabled ? <MonitorX size={13} /> : <Eye size={13} />}{h.enabled ? "Disable" : "Enable"}</button>
                  <button className="ghost" onClick={() => remove(h.id)}><Trash2 size={13} />Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {hooks.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No webhooks configured. Add one above to receive real-time alert notifications.</p>}
      </div>
    </div>
  );
}

// ── API Keys Panel ────────────────────────────────────────────────────────────

function ApiKeysPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const keys = useApi<ApiKey[]>("/api/admin/api-keys", [], token, refresh);
  const [newName, setNewName] = React.useState("");
  const [revealed, setRevealed] = React.useState<string | null>(null);

  async function create() {
    if (!newName.trim()) return;
    try {
      const k = await apiFetch("POST", "/api/admin/api-keys", token, { name: newName }) as ApiKey;
      setRevealed(k.key ?? null);
      setNewName("");
      setRefresh(v => v + 1);
      showToast("API key created — copy it now, it won't be shown again.", "info");
    } catch (e) { showToast((e as Error).message, "error"); }
  }

  async function revoke(id: number) {
    await apiFetch("DELETE", `/api/admin/api-keys/${id}`, token);
    setRefresh(v => v + 1);
    showToast("API key revoked", "success");
  }

  return (
    <div className="panel">
      <div className="panel-title"><h2>API Keys</h2><span>Service account tokens for integrations</span></div>
      {revealed && (
        <div style={{ background: "var(--surface-2)", border: "1px solid var(--amber)", borderRadius: 6, padding: 12, marginBottom: 16 }}>
          <p style={{ fontWeight: 600, marginBottom: 6 }}>⚠ Copy this key now — it will not be shown again:</p>
          <code style={{ wordBreak: "break-all", fontSize: 12 }}>{revealed}</code>
          <button className="ghost small" style={{ marginTop: 8 }} onClick={() => { navigator.clipboard.writeText(revealed); showToast("Copied!", "success"); }}>Copy</button>
          <button className="ghost small" style={{ marginTop: 8, marginLeft: 8 }} onClick={() => setRevealed(null)}>Dismiss</button>
        </div>
      )}
      <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
        <input value={newName} onChange={e => setNewName(e.target.value)} placeholder="Key name (e.g. CI Pipeline)" style={{ flex: 1 }} />
        <button className="primary small" onClick={create}><Plus size={14} />Create Key</button>
      </div>
      <table className="data-table"><thead><tr><th>Name</th><th>Prefix</th><th>Created By</th><th>Status</th><th>Last Used</th><th></th></tr></thead>
        <tbody>
          {keys.data.map(k => (
            <tr key={k.id}>
              <td>{k.name}</td>
              <td><code>{k.prefix}…</code></td>
              <td>{k.created_by}</td>
              <td><span className={`pill ${k.is_active ? "low" : "medium"}`}>{k.is_active ? "Active" : "Revoked"}</span></td>
              <td>{k.last_used_at ? fmtDate(k.last_used_at) : "Never"}</td>
              <td>{k.is_active && <button className="ghost small" onClick={() => revoke(k.id)}><Trash2 size={13} />Revoke</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── OIDC / SSO Panel ─────────────────────────────────────────────────────────

function OidcPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const cfg = useApi<OidcConfig | null>("/api/admin/oidc", null, token, refresh);
  const [form, setForm] = React.useState<Partial<OidcConfig & { client_secret: string }>>({});
  const [editing, setEditing] = React.useState(false);

  React.useEffect(() => {
    if (cfg.data) setForm({ ...cfg.data });
    else setForm({ enabled: false, provider_name: "Generic OIDC", scopes: "openid email profile", issuer_url: "", client_id: "", redirect_uri: `${window.location.origin}/api/auth/oidc/callback` });
  }, [cfg.data]);

  async function save() {
    try {
      await apiFetch("PUT", "/api/admin/oidc", token, form);
      showToast("OIDC configuration saved", "success");
      setEditing(false);
      setRefresh(v => v + 1);
    } catch (e) { showToast((e as Error).message, "error"); }
  }

  const f = (k: keyof typeof form, v: unknown) => setForm(p => ({ ...p, [k]: v }));

  return (
    <div className="panel">
      <div className="panel-title"><h2>SSO / OIDC</h2><button className="ghost small" onClick={() => setEditing(!editing)}>{editing ? "Cancel" : "Configure"}</button></div>
      {!editing && cfg.data && (
        <table className="data-table"><tbody>
          <tr><td><strong>Provider</strong></td><td>{cfg.data.provider_name}</td></tr>
          <tr><td><strong>Issuer URL</strong></td><td>{cfg.data.issuer_url}</td></tr>
          <tr><td><strong>Client ID</strong></td><td>{cfg.data.client_id}</td></tr>
          <tr><td><strong>Redirect URI</strong></td><td>{cfg.data.redirect_uri}</td></tr>
          <tr><td><strong>Status</strong></td><td><span className={`pill ${cfg.data.enabled ? "low" : "medium"}`}>{cfg.data.enabled ? "Enabled" : "Disabled"}</span></td></tr>
        </tbody></table>
      )}
      {(!editing && !cfg.data) && <p className="muted">No OIDC configured. Click Configure to set up SSO.</p>}
      {editing && (
        <div className="admin-form">
          <label>Provider Name<input value={form.provider_name || ""} onChange={e => f("provider_name", e.target.value)} placeholder="Okta / Azure AD / Google" /></label>
          <label>Issuer URL<input value={form.issuer_url || ""} onChange={e => f("issuer_url", e.target.value)} placeholder="https://login.example.com" /></label>
          <label>Client ID<input value={form.client_id || ""} onChange={e => f("client_id", e.target.value)} /></label>
          <label>Client Secret<input type="password" value={(form as { client_secret?: string }).client_secret || ""} onChange={e => f("client_secret", e.target.value)} placeholder="Leave blank to keep existing" /></label>
          <label>Redirect URI<input value={form.redirect_uri || ""} onChange={e => f("redirect_uri", e.target.value)} /></label>
          <label>Scopes<input value={form.scopes || ""} onChange={e => f("scopes", e.target.value)} /></label>
          <label>Default Role for new SSO users
            <select value={(form as { default_role?: string }).default_role || "Analyst"} onChange={e => f("default_role", e.target.value)}>
              <option value="Analyst">Analyst</option>
              <option value="Admin">Admin</option>
              <option value="ReadOnly">ReadOnly</option>
            </select>
          </label>
          <label>Group Claim (OIDC claim containing AD groups)<input value={(form as { group_claim?: string }).group_claim || ""} onChange={e => f("group_claim", e.target.value)} placeholder="groups" /></label>
          <label>Group → Role Map (JSON)<textarea rows={3} value={(form as { group_role_map_json?: string }).group_role_map_json || ""} onChange={e => f("group_role_map_json", e.target.value)} placeholder='{"domain-admins": "Admin", "soc-analysts": "Analyst"}' /></label>
          <label style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
            <input type="checkbox" checked={!!form.enabled} onChange={e => f("enabled", e.target.checked)} />Enabled
          </label>
          <button className="primary" onClick={save}><CheckCheck size={15} />Save OIDC Config</button>
        </div>
      )}
    </div>
  );
}

// ── Audit Log Panel ───────────────────────────────────────────────────────────

function AuditLogPanel({ token }: { token: string }) {
  const [refresh, setRefresh] = React.useState(0);
  const logs = useApi<AuditLogEntry[]>("/api/admin/audit-logs?limit=200", [], token, refresh);

  const methodColor: Record<string, string> = { POST: "#16a34a", PUT: "#d97706", PATCH: "#2563eb", DELETE: "#dc2626" };

  return (
    <div className="panel">
      <div className="panel-title"><h2>Audit Log</h2><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} />Refresh</button></div>
      <div style={{ overflowX: "auto" }}>
        <table className="data-table"><thead><tr><th>Time</th><th>User</th><th>Method</th><th>Path</th><th>Status</th><th>IP</th></tr></thead>
          <tbody>
            {logs.data.map(l => (
              <tr key={l.id}>
                <td style={{ whiteSpace: "nowrap" }}>{fmtDate(l.created_at)}</td>
                <td>{l.user_email || "—"}</td>
                <td><span style={{ color: methodColor[l.method] || "#64748b", fontWeight: 600, fontFamily: "monospace" }}>{l.method}</span></td>
                <td style={{ maxWidth: 300, overflow: "hidden", textOverflow: "ellipsis", fontFamily: "monospace", fontSize: 11 }}>{l.path}</td>
                <td><span className={`pill ${l.status_code < 300 ? "low" : l.status_code < 500 ? "medium" : "critical"}`}>{l.status_code}</span></td>
                <td style={{ fontFamily: "monospace", fontSize: 11 }}>{l.ip_address || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {logs.data.length === 0 && <p className="muted" style={{ textAlign: "center", padding: 24 }}>No audit log entries yet.</p>}
      </div>
    </div>
  );
}

// ── MFA Setup Panel ───────────────────────────────────────────────────────────

function MfaSetupPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const status = useApi<{ enabled: boolean }>("/api/mfa/status", { enabled: false }, token, refresh);
  const [step, setStep] = React.useState<"idle" | "setup" | "verify">("idle");
  const [uri, setUri] = React.useState("");
  const [backupCodes, setBackupCodes] = React.useState<string[]>([]);
  const [code, setCode] = React.useState("");

  async function startSetup() {
    try {
      const res = await apiFetch("POST", "/api/mfa/setup", token, {}) as { provisioning_uri: string; backup_codes: string[] };
      setUri(res.provisioning_uri);
      setBackupCodes(res.backup_codes);
      setStep("setup");
    } catch (e) { showToast((e as Error).message, "error"); }
  }

  async function verify() {
    try {
      await apiFetch("POST", "/api/mfa/verify", token, { code });
      showToast("MFA enabled successfully!", "success");
      setStep("idle");
      setRefresh(v => v + 1);
    } catch (e) { showToast((e as Error).message, "error"); }
  }

  async function disable() {
    try {
      await apiFetch("POST", "/api/mfa/disable", token, {});
      showToast("MFA disabled", "success");
      setRefresh(v => v + 1);
    } catch (e) { showToast((e as Error).message, "error"); }
  }

  return (
    <div className="panel">
      <div className="panel-title"><h2>Two-Factor Authentication</h2></div>
      {status.data.enabled ? (
        <div>
          <p style={{ color: "var(--green)", fontWeight: 600, marginBottom: 12 }}>✓ MFA is enabled for your account.</p>
          <button className="ghost" onClick={disable}><XCircle size={15} />Disable MFA</button>
        </div>
      ) : step === "idle" ? (
        <div>
          <p className="muted" style={{ marginBottom: 12 }}>Add an extra layer of security with a TOTP authenticator app (Google Authenticator, Authy, etc.).</p>
          <button className="primary" onClick={startSetup}><ShieldCheck size={15} />Set Up MFA</button>
        </div>
      ) : step === "setup" ? (
        <div>
          <p style={{ fontWeight: 600, marginBottom: 8 }}>1. Scan this URI with your authenticator app:</p>
          <code style={{ display: "block", wordBreak: "break-all", fontSize: 11, background: "var(--surface-2)", padding: 10, borderRadius: 6, marginBottom: 12 }}>{uri}</code>
          <p style={{ fontWeight: 600, marginBottom: 4 }}>2. Save these backup codes in a safe place:</p>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4, marginBottom: 12 }}>
            {backupCodes.map(c => <code key={c} style={{ background: "var(--surface-2)", padding: "2px 6px", borderRadius: 4, fontSize: 12 }}>{c}</code>)}
          </div>
          <button className="primary small" onClick={() => setStep("verify")}><CheckCheck size={14} />I've saved the codes → Verify</button>
        </div>
      ) : (
        <div className="admin-form">
          <label>Enter the 6-digit code from your app:<input value={code} onChange={e => setCode(e.target.value)} placeholder="000000" maxLength={6} autoFocus /></label>
          <button className="primary" onClick={verify}><CheckCircle2 size={15} />Confirm &amp; Enable MFA</button>
          <button className="ghost" onClick={() => setStep("idle")}>Cancel</button>
        </div>
      )}
    </div>
  );
}

// ── Evidence Panel (GRC controls) ─────────────────────────────────────────────

function EvidencePanel({ token, controlRef, auditId }: { token: string; controlRef?: string; auditId?: number }) {
  const [refresh, setRefresh] = React.useState(0);
  const params = new URLSearchParams();
  if (controlRef) params.set("control_ref", controlRef);
  if (auditId) params.set("audit_id", String(auditId));
  const evidence = useApi<EvidenceFile[]>(`/api/grc/evidence?${params}`, [], token, refresh);
  const [form, setForm] = React.useState({ name: "", url: "", file_type: "document", description: "" });
  const { show, toast, clear } = useToast();

  async function add() {
    if (!form.name || !form.url) return;
    try {
      await apiFetch("POST", "/api/grc/evidence", token, { ...form, control_ref: controlRef, audit_id: auditId });
      setForm({ name: "", url: "", file_type: "document", description: "" });
      setRefresh(v => v + 1);
      show("Evidence added", "success");
    } catch (e) { show((e as Error).message, "error"); }
  }

  return (
    <div style={{ marginTop: 16 }}>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <p style={{ fontWeight: 600, marginBottom: 8, fontSize: 13 }}>Evidence Files</p>
      <div style={{ display: "flex", gap: 8, marginBottom: 8, flexWrap: "wrap" }}>
        <input value={form.name} onChange={e => setForm(p => ({ ...p, name: e.target.value }))} placeholder="Name" style={{ flex: 2 }} />
        <input value={form.url} onChange={e => setForm(p => ({ ...p, url: e.target.value }))} placeholder="URL or path" style={{ flex: 3 }} />
        <select value={form.file_type} onChange={e => setForm(p => ({ ...p, file_type: e.target.value }))}>
          <option value="document">Document</option><option value="screenshot">Screenshot</option><option value="log">Log</option><option value="config">Config</option>
        </select>
        <button className="primary small" onClick={add}><Plus size={14} />Add URL</button>
      </div>
      <EvidenceUpload token={token} controlRef={controlRef} auditId={auditId} onUploaded={() => setRefresh(v => v + 1)} />
      {evidence.data.map(e => (
        <div key={e.id} style={{ display: "flex", gap: 8, alignItems: "center", padding: "4px 0", borderBottom: "1px solid var(--border)" }}>
          <FileText size={14} />
          <a href={e.url || "#"} target="_blank" rel="noreferrer" style={{ flex: 1, fontSize: 13 }}>{e.name}</a>
          <span className="pill medium" style={{ fontSize: 10 }}>{e.file_type}</span>
          <span className="muted" style={{ fontSize: 11 }}>{e.uploaded_by}</span>
        </div>
      ))}
      {evidence.data.length === 0 && <p className="muted" style={{ fontSize: 12 }}>No evidence attached.</p>}
    </div>
  );
}

// ── Playbook Run History ──────────────────────────────────────────────────────

function PlaybookRunHistory({ token, playbookId }: { token: string; playbookId: number }) {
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

// ── Process Tree View ─────────────────────────────────────────────────────────

function ProcessTreeNode({ node, depth = 0 }: { node: ProcessNode; depth?: number }) {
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

function ProcessTreeView({ token, assetId }: { token: string; assetId: number }) {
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

// ── Vuln Exception Modal ──────────────────────────────────────────────────────

function VulnExceptionModal({ token, finding, onClose }: { token: string; finding: { id: number; cve: string }; onClose: () => void }) {
  const [refresh, setRefresh] = React.useState(0);
  const exceptions = useApi<VulnException[]>(`/api/vuln/findings/${finding.id}/exceptions`, [], token, refresh);
  const [reason, setReason] = React.useState("");
  const [exType, setExType] = React.useState("risk_accepted");
  const { show, toast, clear } = useToast();

  async function create() {
    if (!reason.trim()) return;
    try {
      await apiFetch("POST", `/api/vuln/findings/${finding.id}/exceptions`, token, { reason, exception_type: exType });
      setReason("");
      setRefresh(v => v + 1);
      show("Exception requested", "success");
    } catch (e) { show((e as Error).message, "error"); }
  }

  return (
    <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", zIndex: 1000, display: "flex", alignItems: "center", justifyContent: "center" }}>
      <div style={{ background: "var(--surface)", borderRadius: 10, padding: 24, maxWidth: 520, width: "90%", maxHeight: "80vh", overflowY: "auto" }}>
        {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
          <h3 style={{ margin: 0 }}>Exceptions for {finding.cve}</h3>
          <button className="ghost small" onClick={onClose}><X size={16} /></button>
        </div>
        <div className="admin-form" style={{ marginBottom: 16 }}>
          <label>Type
            <select value={exType} onChange={e => setExType(e.target.value)}>
              <option value="risk_accepted">Risk Accepted</option>
              <option value="false_positive">False Positive</option>
              <option value="compensating_control">Compensating Control</option>
            </select>
          </label>
          <label>Reason / Justification<textarea value={reason} onChange={e => setReason(e.target.value)} rows={3} placeholder="Explain why this exception is warranted…" /></label>
          <button className="primary small" onClick={create}><Plus size={14} />Request Exception</button>
        </div>
        <p style={{ fontWeight: 600, marginBottom: 8, fontSize: 13 }}>Existing Exceptions</p>
        {exceptions.data.length === 0 ? <p className="muted" style={{ fontSize: 12 }}>None.</p> : exceptions.data.map(ex => (
          <div key={ex.id} style={{ background: "var(--surface-2)", borderRadius: 6, padding: 10, marginBottom: 8 }}>
            <div style={{ display: "flex", gap: 8, marginBottom: 4 }}>
              <span className={`pill ${ex.status === "approved" ? "low" : ex.status === "rejected" ? "critical" : "medium"}`}>{ex.status}</span>
              <span style={{ fontSize: 12, fontWeight: 600 }}>{ex.exception_type.replace(/_/g, " ")}</span>
            </div>
            <p style={{ fontSize: 12, margin: "2px 0" }}>{ex.reason}</p>
            <p style={{ fontSize: 11, color: "var(--muted)", margin: 0 }}>by {ex.requested_by} · {fmtDate(ex.created_at)}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Phase 8: Scanner View ─────────────────────────────────────────────────────

function ScannerView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function ScanTargetsTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function ScanResultsTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function BehaviorTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function CorrelationsTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

// ── Qualys 100%: New Scanner Tabs ─────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  critical: "critical", high: "high", medium: "medium", low: "low", info: "info", unknown: "medium",
};

function EpssTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function NetworkScanTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function DastTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function CspmTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function ContainerScanTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function SslCertTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

// ── Phase 8: GRC Workflows Tab ────────────────────────────────────────────────

function WorkflowsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [subtab, setSubtab] = React.useState<"instances" | "templates">("instances");
  const { show } = useToast();
  const [refresh, setRefresh] = React.useState(0);
  const templates = useApi<WorkflowTemplate[]>("/api/workflow/templates", [], token, refresh);
  const instances = useApi<WorkflowInstance[]>("/api/workflow/instances", [], token, refresh);
  const [showNewTemplate, setShowNewTemplate] = React.useState(false);
  const [tmplForm, setTmplForm] = React.useState({ name: "", description: "", trigger_type: "manual", steps: [{ title: "Review", description: "", assignee_role: "Analyst", sla_hours: 24 }] });
  const [savingTmpl, setSavingTmpl] = React.useState(false);

  async function createTemplate() {
    setSavingTmpl(true);
    try {
      await apiFetch("POST", "/api/workflow/templates", token, tmplForm);
      show("Template created", "success");
      setShowNewTemplate(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
    setSavingTmpl(false);
  }

  async function launchInstance(templateId: number) {
    try {
      await apiFetch("POST", "/api/workflow/instances", token, { template_id: templateId });
      show("Workflow launched", "success");
      setSubtab("instances");
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function advanceStep(instanceId: number, note: string) {
    try {
      await apiFetch("POST", `/api/workflow/instances/${instanceId}/advance`, token, { note });
      show("Step advanced", "success");
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="tab-bar" style={{ marginBottom: 12 }}>
        <button className={subtab === "instances" ? "active" : ""} onClick={() => setSubtab("instances")}>Active Workflows</button>
        <button className={subtab === "templates" ? "active" : ""} onClick={() => setSubtab("templates")}>Templates</button>
      </div>
      {subtab === "templates" && (
        <div>
          <div className="panel-header">
            <h3>Workflow Templates</h3>
            {isAdmin && <button className="primary small" onClick={() => setShowNewTemplate(v => !v)}><Plus size={14} />New Template</button>}
          </div>
          {showNewTemplate && (
            <div className="card" style={{ marginBottom: 16 }}>
              <input className="filter-select" style={{ marginBottom: 8, width: "100%" }} placeholder="Template name" value={tmplForm.name} onChange={e => setTmplForm(f => ({ ...f, name: e.target.value }))} />
              <input className="filter-select" style={{ marginBottom: 8, width: "100%" }} placeholder="Description" value={tmplForm.description} onChange={e => setTmplForm(f => ({ ...f, description: e.target.value }))} />
              <select className="filter-select" style={{ marginBottom: 8 }} value={tmplForm.trigger_type} onChange={e => setTmplForm(f => ({ ...f, trigger_type: e.target.value }))}>
                <option value="manual">Manual</option>
                <option value="risk">Risk Acceptance</option>
                <option value="policy">Policy Approval</option>
                <option value="vendor">Vendor Assessment</option>
              </select>
              {tmplForm.steps.map((step, i) => (
                <div key={i} style={{ display: "flex", gap: 8, marginBottom: 6 }}>
                  <input className="filter-select" placeholder={`Step ${i + 1} title`} value={step.title} onChange={e => { const steps = [...tmplForm.steps]; steps[i] = { ...steps[i], title: e.target.value }; setTmplForm(f => ({ ...f, steps })); }} />
                  <input className="filter-select" placeholder="Assignee role" value={step.assignee_role ?? ""} onChange={e => { const steps = [...tmplForm.steps]; steps[i] = { ...steps[i], assignee_role: e.target.value }; setTmplForm(f => ({ ...f, steps })); }} />
                  <input className="filter-select" type="number" placeholder="SLA hours" value={step.sla_hours ?? 24} onChange={e => { const steps = [...tmplForm.steps]; steps[i] = { ...steps[i], sla_hours: parseInt(e.target.value) }; setTmplForm(f => ({ ...f, steps })); }} style={{ width: 90 }} />
                  <button className="ghost small" onClick={() => setTmplForm(f => ({ ...f, steps: f.steps.filter((_, j) => j !== i) }))}><X size={12} /></button>
                </div>
              ))}
              <button className="ghost small" onClick={() => setTmplForm(f => ({ ...f, steps: [...f.steps, { title: "New Step", description: "", assignee_role: "Analyst", sla_hours: 24 }] }))}><Plus size={13} />Add Step</button>
              <div style={{ marginTop: 10 }}>
                <button className="primary small" onClick={createTemplate} disabled={savingTmpl}>{savingTmpl ? "Saving…" : "Create"}</button>
                <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowNewTemplate(false)}>Cancel</button>
              </div>
            </div>
          )}
          {templates.data.map(t => (
            <div key={t.id} className="card" style={{ marginBottom: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <div>
                  <strong>{t.name}</strong>
                  {t.description && <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>{t.description}</span>}
                  <span className="pill medium" style={{ marginLeft: 8 }}>{t.trigger_type}</span>
                </div>
                <button className="ghost small" onClick={() => launchInstance(t.id)}><Play size={13} />Launch</button>
              </div>
              <div style={{ marginTop: 6, display: "flex", gap: 6 }}>
                {t.steps.map((s, i) => <span key={i} style={{ background: "var(--surface-2)", borderRadius: 4, padding: "2px 8px", fontSize: 12 }}>{i + 1}. {s.title}</span>)}
              </div>
            </div>
          ))}
        </div>
      )}
      {subtab === "instances" && (
        <div>
          <div className="panel-header"><h3>Active Workflows</h3><button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button></div>
          {instances.data.map(inst => (
            <div key={inst.id} className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                <div>
                  <strong>{inst.template_name ?? `Workflow #${inst.id}`}</strong>
                  <span className={`pill ${inst.status === "completed" ? "low" : inst.status === "cancelled" ? "critical" : "medium"}`} style={{ marginLeft: 8 }}>{inst.status}</span>
                </div>
                <span className="muted" style={{ fontSize: 12 }}>Step {inst.current_step + 1} of {inst.steps_state.length}</span>
              </div>
              <div style={{ display: "flex", gap: 4, marginBottom: 10 }}>
                {inst.steps_state.map((s, i) => (
                  <div key={i} style={{ flex: 1, background: s.status === "completed" ? "var(--severity-low)" : s.status === "in_progress" ? "var(--severity-medium)" : "var(--surface-2)", borderRadius: 4, padding: "4px 8px", fontSize: 12, textAlign: "center" }}>
                    {s.title}
                  </div>
                ))}
              </div>
              {inst.status === "in_progress" && (
                <button className="primary small" onClick={() => advanceStep(inst.id, "")}><ChevronRight size={14} />Advance Step</button>
              )}
              <div className="muted" style={{ fontSize: 11, marginTop: 6 }}>Started by {inst.created_by} · {fmtDate(inst.created_at)}</div>
            </div>
          ))}
          {instances.data.length === 0 && <p className="muted">No active workflows.</p>}
        </div>
      )}
    </div>
  );
}

// ── Phase 8: BCP / DRP Tab ────────────────────────────────────────────────────

function BcpTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const plans = useApi<BcpPlan[]>("/api/workflow/bcp", [], token, refresh);
  const { show } = useToast();
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", description: "", plan_type: "bcp", rto_hours: 4, rpo_hours: 1, owner: "" });
  const [saving, setSaving] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [scenarios, setScenarios] = React.useState<Record<number, BcpScenario[]>>({});
  const [showScenarioForm, setShowScenarioForm] = React.useState<number | null>(null);
  const [scenarioForm, setScenarioForm] = React.useState({ name: "", likelihood: "Medium", impact: "High", recovery_steps: "", responsible_team: "" });

  async function loadScenarios(planId: number) {
    try {
      const data = await apiFetch("GET", `/api/workflow/bcp/${planId}/scenarios`, token) as BcpScenario[];
      setScenarios(s => ({ ...s, [planId]: data }));
      setExpanded(e => e === planId ? null : planId);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function createPlan() {
    setSaving(true);
    try {
      await apiFetch("POST", "/api/workflow/bcp", token, form);
      show("Plan created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
    setSaving(false);
  }

  async function addScenario(planId: number) {
    try {
      await apiFetch("POST", `/api/workflow/bcp/${planId}/scenarios`, token, scenarioForm);
      show("Scenario added", "success");
      setShowScenarioForm(null);
      setScenarioForm({ name: "", likelihood: "Medium", impact: "High", recovery_steps: "", responsible_team: "" });
      const data = await apiFetch("GET", `/api/workflow/bcp/${planId}/scenarios`, token) as BcpScenario[];
      setScenarios(s => ({ ...s, [planId]: data }));
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Business Continuity Plans</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Plan</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Plan name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" value={form.plan_type} onChange={e => setForm(f => ({ ...f, plan_type: e.target.value }))}>
              <option value="bcp">BCP</option>
              <option value="drp">DRP</option>
              <option value="coop">COOP</option>
            </select>
            <input className="filter-select" placeholder="Owner" value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} />
            <input className="filter-select" type="number" placeholder="RTO (hours)" value={form.rto_hours} onChange={e => setForm(f => ({ ...f, rto_hours: parseInt(e.target.value) }))} />
            <input className="filter-select" type="number" placeholder="RPO (hours)" value={form.rpo_hours} onChange={e => setForm(f => ({ ...f, rpo_hours: parseInt(e.target.value) }))} />
            <input className="filter-select" placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
          </div>
          <button className="primary small" onClick={createPlan} disabled={saving}>{saving ? "Saving…" : "Create"}</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {plans.loading ? <p className="muted">Loading…</p> : plans.data.map(p => (
        <div key={p.id} className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <div>
              <strong>{p.name}</strong>
              <span className="pill medium" style={{ marginLeft: 8 }}>{p.plan_type.toUpperCase()}</span>
              <span className={`pill ${p.status === "approved" ? "low" : "medium"}`} style={{ marginLeft: 4 }}>{p.status}</span>
            </div>
            <button className="ghost small" onClick={() => loadScenarios(p.id)}>
              {expanded === p.id ? <ChevronUp size={14} /> : <ChevronDown size={14} />}Scenarios
            </button>
          </div>
          <div style={{ display: "flex", gap: 20, marginTop: 8, fontSize: 13 }}>
            {p.rto_hours && <span>RTO: <strong>{p.rto_hours}h</strong></span>}
            {p.rpo_hours && <span>RPO: <strong>{p.rpo_hours}h</strong></span>}
            {p.owner && <span className="muted">Owner: {p.owner}</span>}
            {p.last_tested && <span className="muted">Tested: {fmtDate(p.last_tested)}</span>}
          </div>
          {expanded === p.id && scenarios[p.id] && (
            <div style={{ marginTop: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-muted)" }}>Scenarios</span>
                {isAdmin && (
                  <button className="ghost small" style={{ fontSize: 11 }} onClick={() => setShowScenarioForm(showScenarioForm === p.id ? null : p.id)}>
                    <Plus size={12} />Add Scenario
                  </button>
                )}
              </div>
              {showScenarioForm === p.id && (
                <div style={{ background: "var(--surface-3,#f1f5f9)", borderRadius: 6, padding: 10, marginBottom: 8 }}>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 8, marginBottom: 8 }}>
                    <input className="filter-select" placeholder="Scenario name" value={scenarioForm.name} onChange={e => setScenarioForm(f => ({ ...f, name: e.target.value }))} />
                    <select className="filter-select" value={scenarioForm.likelihood} onChange={e => setScenarioForm(f => ({ ...f, likelihood: e.target.value }))}>
                      {["Low","Medium","High","Critical"].map(l => <option key={l}>{l}</option>)}
                    </select>
                    <select className="filter-select" value={scenarioForm.impact} onChange={e => setScenarioForm(f => ({ ...f, impact: e.target.value }))}>
                      {["Low","Medium","High","Critical"].map(l => <option key={l}>{l}</option>)}
                    </select>
                    <input className="filter-select" placeholder="Responsible team" value={scenarioForm.responsible_team} onChange={e => setScenarioForm(f => ({ ...f, responsible_team: e.target.value }))} />
                    <textarea className="filter-select" placeholder="Recovery steps…" value={scenarioForm.recovery_steps} onChange={e => setScenarioForm(f => ({ ...f, recovery_steps: e.target.value }))} rows={2} style={{ gridColumn: "span 2" }} />
                  </div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button className="primary small" onClick={() => addScenario(p.id)}>Save Scenario</button>
                    <button className="ghost small" onClick={() => setShowScenarioForm(null)}>Cancel</button>
                  </div>
                </div>
              )}
              {scenarios[p.id].length === 0 ? <p className="muted" style={{ fontSize: 12 }}>No scenarios yet.</p> : scenarios[p.id].map(sc => (
                <div key={sc.id} style={{ background: "var(--surface-2)", borderRadius: 6, padding: 10, marginBottom: 6 }}>
                  <strong style={{ fontSize: 13 }}>{sc.name}</strong>
                  <div style={{ display: "flex", gap: 12, marginTop: 4, fontSize: 12 }}>
                    <span>Likelihood: <strong>{sc.likelihood}</strong></span>
                    <span>Impact: <strong>{sc.impact}</strong></span>
                    {sc.responsible_team && <span className="muted">{sc.responsible_team}</span>}
                  </div>
                  {sc.recovery_steps && <p style={{ fontSize: 12, margin: "6px 0 0", whiteSpace: "pre-line" }}>{sc.recovery_steps}</p>}
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
      {!plans.loading && plans.data.length === 0 && <p className="muted">No BCP plans.</p>}
    </div>
  );
}

// ── Phase 8: Vendor Questionnaires Tab ────────────────────────────────────────

function QuestionnairesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const qs = useApi<VendorQuestionnaire[]>("/api/workflow/questionnaires", [], token, refresh);
  const { show } = useToast();
  const [selected, setSelected] = React.useState<VendorQuestionnaire | null>(null);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState({ title: "", vendor_name: "", assignee_email: "" });
  const [saving, setSaving] = React.useState(false);
  const [answers, setAnswers] = React.useState<Record<number, string>>({});

  async function create() {
    setSaving(true);
    try {
      await apiFetch("POST", "/api/workflow/questionnaires", token, form);
      show("Questionnaire created", "success");
      setShowForm(false);
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
    setSaving(false);
  }

  async function submitAnswers() {
    if (!selected) return;
    const questions = selected.questions.map(q => ({ ...q, answer: answers[q.id] ?? q.answer ?? "" }));
    try {
      await apiFetch("PATCH", `/api/workflow/questionnaires/${selected.id}`, token, { questions, status: "submitted" });
      show("Submitted", "success");
      setSelected(null);
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  if (selected) {
    return (
      <div>
        <button className="ghost small" onClick={() => setSelected(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} />Back</button>
        <div className="card" style={{ marginTop: 12 }}>
          <h4 style={{ marginBottom: 4 }}>{selected.title}</h4>
          <div style={{ display: "flex", gap: 12, marginBottom: 12, fontSize: 13 }}>
            <span className={`pill ${selected.status === "submitted" ? "low" : selected.status === "reviewed" ? "medium" : "high"}`}>{selected.status}</span>
            {selected.score != null && <span>Score: <strong>{selected.score}/100</strong></span>}
          </div>
          {selected.questions.map(q => (
            <div key={q.id} style={{ marginBottom: 16 }}>
              <div style={{ display: "flex", gap: 8, marginBottom: 4, alignItems: "center" }}>
                <span className="pill medium" style={{ fontSize: 11 }}>{q.category}</span>
                <span style={{ fontWeight: 600, fontSize: 13 }}>{q.question}</span>
              </div>
              {selected.status === "pending" ? (
                <select className="filter-select" value={answers[q.id] ?? q.answer ?? ""} onChange={e => setAnswers(a => ({ ...a, [q.id]: e.target.value }))}>
                  <option value="">— Select —</option>
                  <option value="yes">Yes</option>
                  <option value="no">No</option>
                  <option value="partial">Partial</option>
                  <option value="na">N/A</option>
                </select>
              ) : (
                <span className={`pill ${q.answer === "yes" ? "low" : q.answer === "no" ? "critical" : "medium"}`}>{q.answer || "—"}</span>
              )}
            </div>
          ))}
          {selected.status === "pending" && (
            <button className="primary small" onClick={submitAnswers}><Send size={14} />Submit Answers</button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Vendor Questionnaires</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Questionnaire</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Title" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            <input className="filter-select" placeholder="Vendor name" value={form.vendor_name} onChange={e => setForm(f => ({ ...f, vendor_name: e.target.value }))} />
            <input className="filter-select" placeholder="Assignee email" value={form.assignee_email} onChange={e => setForm(f => ({ ...f, assignee_email: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create} disabled={saving}>{saving ? "Saving…" : "Create"}</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {qs.loading ? <p className="muted">Loading…</p> : (
        <table className="data-table">
          <thead><tr><th>Title</th><th>Vendor</th><th>Status</th><th>Score</th><th>Assignee</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {qs.data.map(q => (
              <tr key={q.id}>
                <td style={{ fontWeight: 600 }}>{q.title}</td>
                <td>{q.vendor_name ?? "—"}</td>
                <td><span className={`pill ${q.status === "submitted" ? "low" : q.status === "reviewed" ? "medium" : "high"}`}>{q.status}</span></td>
                <td>{q.score != null ? `${q.score}/100` : "—"}</td>
                <td className="muted">{q.assignee_email ?? "—"}</td>
                <td className="muted">{fmtDate(q.created_at)}</td>
                <td><button className="ghost small" onClick={() => setSelected(q)}>Open</button></td>
              </tr>
            ))}
            {qs.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No questionnaires.</td></tr>}
          </tbody>
        </table>
      )}
    </div>
  );
}

// ── GRC 100%: Privacy & Data Protection Tab ──────────────────────────────────

type DataAsset = { id: number; name: string; asset_type: string; data_classification: string; sensitivity_level: string; owner: string | null; personal_data: boolean; special_category_data: boolean; encryption_at_rest: boolean; encryption_in_transit: boolean; legal_basis: string | null; created_at: string };
type PIARecord = { id: number; title: string; data_asset_id: number | null; is_high_risk: boolean; status: string; reviewer: string | null; created_by: string; created_at: string };
type DSR = { id: number; request_type: string; data_subject_name: string; data_subject_email: string | null; status: string; assigned_to: string | null; due_date: string | null; completed_at: string | null; created_at: string };

function PrivacyTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [subtab, setSubtab] = React.useState<"assets" | "pia" | "dsr">("assets");
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const assets = useApi<DataAsset[]>("/api/privacy/assets", [], token, refresh);
  const pias = useApi<PIARecord[]>("/api/privacy/pia", [], token, refresh);
  const dsrs = useApi<DSR[]>("/api/privacy/dsr", [], token, refresh);
  const overview = useApi<any>("/api/privacy/overview", null, token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});

  const classColors: Record<string, string> = { public: "low", internal: "medium", confidential: "high", restricted: "critical", secret: "critical" };

  async function createAsset() {
    try { await apiFetch("POST", "/api/privacy/assets", token, form); show("Asset created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function createPia() {
    try { await apiFetch("POST", "/api/privacy/pia", token, form); show("PIA created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function createDsr() {
    try { await apiFetch("POST", "/api/privacy/dsr", token, form); show("DSR logged", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function deleteItem(path: string) {
    if (!confirm("Delete?")) return;
    try { await apiFetch("DELETE", path, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const ov = overview.data;

  return (
    <div>
      {ov && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
          <div className="metric-card"><div className="metric-value">{ov.data_assets?.total ?? 0}</div><div className="metric-label">Data Assets</div></div>
          <div className="metric-card"><div className="metric-value">{ov.data_assets?.with_personal_data ?? 0}</div><div className="metric-label">With PII</div></div>
          <div className="metric-card"><div className="metric-value" style={{ color: ov.data_subject_requests?.overdue > 0 ? "#ef4444" : undefined }}>{ov.data_subject_requests?.overdue ?? 0}</div><div className="metric-label">Overdue DSRs</div></div>
          <div className="metric-card"><div className="metric-value">{ov.pia_assessments?.draft ?? 0}</div><div className="metric-label">PIAs in Draft</div></div>
        </div>
      )}
      <div className="tab-bar" style={{ marginBottom: 12 }}>
        <button className={subtab === "assets" ? "active" : ""} onClick={() => { setSubtab("assets"); setShowForm(false); }}><Database size={14} />Data Assets</button>
        <button className={subtab === "pia" ? "active" : ""} onClick={() => { setSubtab("pia"); setShowForm(false); }}><ClipboardCheck size={14} />PIA / DPIA</button>
        <button className={subtab === "dsr" ? "active" : ""} onClick={() => { setSubtab("dsr"); setShowForm(false); }}><Users size={14} />DSRs</button>
      </div>

      {subtab === "assets" && (
        <div>
          <div className="panel-header">
            <h3>Data Asset Register</h3>
            <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Add Asset</button>
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
                <input className="filter-select" placeholder="Name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, asset_type: e.target.value }))}>
                  <option value="database">Database</option><option value="application">Application</option><option value="file_system">File System</option><option value="api">API</option><option value="cloud_storage">Cloud Storage</option>
                </select>
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, data_classification: e.target.value }))}>
                  <option value="internal">Internal</option><option value="public">Public</option><option value="confidential">Confidential</option><option value="restricted">Restricted</option><option value="secret">Secret</option>
                </select>
                <input className="filter-select" placeholder="Owner" onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, sensitivity_level: e.target.value }))}>
                  <option value="medium">Medium</option><option value="low">Low</option><option value="high">High</option><option value="critical">Critical</option>
                </select>
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                  <input type="checkbox" onChange={e => setForm(f => ({ ...f, personal_data: e.target.checked }))} /> Contains PII
                </label>
              </div>
              <button className="primary small" onClick={createAsset}>Save</button>
              <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          )}
          <table className="data-table">
            <thead><tr><th>Name</th><th>Type</th><th>Classification</th><th>Sensitivity</th><th>PII</th><th>Enc. at Rest</th><th>Owner</th>{isAdmin && <th></th>}</tr></thead>
            <tbody>
              {assets.data.map(a => (
                <tr key={a.id}>
                  <td style={{ fontWeight: 600 }}>{a.name}</td>
                  <td className="muted">{a.asset_type}</td>
                  <td><span className={`pill ${classColors[a.data_classification] || "medium"}`}>{a.data_classification}</span></td>
                  <td><span className={`pill ${a.sensitivity_level === "critical" ? "critical" : a.sensitivity_level === "high" ? "high" : "medium"}`}>{a.sensitivity_level}</span></td>
                  <td>{a.personal_data ? <CheckCircle2 size={14} style={{ color: "#22c55e" }} /> : <MinusCircle size={14} className="muted" />}</td>
                  <td>{a.encryption_at_rest ? <CheckCircle2 size={14} style={{ color: "#22c55e" }} /> : <XCircle size={14} style={{ color: "#ef4444" }} />}</td>
                  <td className="muted">{a.owner ?? "—"}</td>
                  {isAdmin && <td><button className="ghost small" onClick={() => deleteItem(`/api/privacy/assets/${a.id}`)}><Trash2 size={13} /></button></td>}
                </tr>
              ))}
              {assets.data.length === 0 && <tr><td colSpan={8} className="muted" style={{ textAlign: "center" }}>No data assets.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      {subtab === "pia" && (
        <div>
          <div className="panel-header">
            <h3>Privacy Impact Assessments</h3>
            <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New PIA</button>
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
                <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
                <input className="filter-select" placeholder="Processing activity" onChange={e => setForm(f => ({ ...f, processing_activity: e.target.value }))} />
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                  <input type="checkbox" onChange={e => setForm(f => ({ ...f, is_high_risk: e.target.checked }))} /> High Risk Processing
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                  <input type="checkbox" onChange={e => setForm(f => ({ ...f, dpo_consulted: e.target.checked }))} /> DPO Consulted
                </label>
              </div>
              <button className="primary small" onClick={createPia}>Save</button>
              <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          )}
          <table className="data-table">
            <thead><tr><th>Title</th><th>High Risk</th><th>DPO</th><th>Status</th><th>Reviewer</th><th>Created</th>{isAdmin && <th></th>}</tr></thead>
            <tbody>
              {pias.data.map(p => (
                <tr key={p.id}>
                  <td style={{ fontWeight: 600 }}>{p.title}</td>
                  <td>{p.is_high_risk ? <span className="pill critical">Yes</span> : <span className="pill low">No</span>}</td>
                  <td className="muted">{p.status}</td>
                  <td><span className={`pill ${p.status === "approved" ? "low" : p.status === "rejected" ? "critical" : "medium"}`}>{p.status}</span></td>
                  <td className="muted">{p.reviewer ?? "—"}</td>
                  <td className="muted">{fmtDate(p.created_at)}</td>
                  {isAdmin && <td><button className="ghost small" onClick={() => deleteItem(`/api/privacy/pia/${p.id}`)}><Trash2 size={13} /></button></td>}
                </tr>
              ))}
              {pias.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No PIAs.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      {subtab === "dsr" && (
        <div>
          <div className="panel-header">
            <h3>Data Subject Requests</h3>
            <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Log Request</button>
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
                <input className="filter-select" placeholder="Data subject name" onChange={e => setForm(f => ({ ...f, data_subject_name: e.target.value }))} />
                <input className="filter-select" placeholder="Email" type="email" onChange={e => setForm(f => ({ ...f, data_subject_email: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, request_type: e.target.value }))}>
                  <option value="access">Access</option><option value="erasure">Erasure</option><option value="rectification">Rectification</option><option value="portability">Portability</option><option value="restriction">Restriction</option><option value="objection">Objection</option>
                </select>
              </div>
              <button className="primary small" onClick={createDsr}>Log</button>
              <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          )}
          <table className="data-table">
            <thead><tr><th>Subject</th><th>Type</th><th>Status</th><th>Due</th><th>Assigned To</th><th>Received</th>{isAdmin && <th></th>}</tr></thead>
            <tbody>
              {dsrs.data.map(d => (
                <tr key={d.id}>
                  <td style={{ fontWeight: 600 }}>{d.data_subject_name}</td>
                  <td><span className="pill medium">{d.request_type}</span></td>
                  <td><span className={`pill ${d.status === "completed" ? "low" : d.status === "rejected" ? "critical" : "medium"}`}>{d.status}</span></td>
                  <td className="muted">{d.due_date ? fmtDate(d.due_date) : "—"}</td>
                  <td className="muted">{d.assigned_to ?? "—"}</td>
                  <td className="muted">{fmtDate(d.created_at)}</td>
                  {isAdmin && <td><button className="ghost small" onClick={() => deleteItem(`/api/privacy/dsr/${d.id}`)}><Trash2 size={13} /></button></td>}
                </tr>
              ))}
              {dsrs.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No requests.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── GRC 100%: Training & Awareness Tab ───────────────────────────────────────

type TrainingCampaignT = { id: number; title: string; campaign_type: string; target_group: string | null; status: string; due_date: string | null; enrolled: number; completed: number; completion_pct: number; created_at: string };
type PhishingSimT = { id: number; title: string; template_type: string; sent_count: number; clicked_count: number; reported_count: number; click_rate_pct: number; report_rate_pct: number; status: string; launched_at: string | null; created_at: string };

function TrainingTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [subtab, setSubtab] = React.useState<"campaigns" | "phishing">("campaigns");
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const campaigns = useApi<TrainingCampaignT[]>("/api/grc/training/campaigns", [], token, refresh);
  const phishing = useApi<PhishingSimT[]>("/api/grc/training/phishing", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function createCampaign() {
    try { await apiFetch("POST", "/api/grc/training/campaigns", token, { campaign_type: "awareness", ...form }); show("Campaign created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function createPhishing() {
    try { await apiFetch("POST", "/api/grc/training/phishing", token, { template_type: "link", ...form }); show("Simulation created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function deleteItem(path: string) {
    if (!confirm("Delete?")) return;
    try { await apiFetch("DELETE", path, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="tab-bar" style={{ marginBottom: 12 }}>
        <button className={subtab === "campaigns" ? "active" : ""} onClick={() => { setSubtab("campaigns"); setShowForm(false); }}><GraduationCap size={14} />Campaigns</button>
        <button className={subtab === "phishing" ? "active" : ""} onClick={() => { setSubtab("phishing"); setShowForm(false); }}><Mail size={14} />Phishing Sims</button>
      </div>

      {subtab === "campaigns" && (
        <div>
          <div className="panel-header">
            <h3>Training Campaigns</h3>
            <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Campaign</button>
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
                <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, campaign_type: e.target.value }))}>
                  <option value="awareness">Awareness</option><option value="phishing">Phishing</option><option value="compliance">Compliance</option><option value="technical">Technical</option>
                </select>
                <input className="filter-select" placeholder="Target group" onChange={e => setForm(f => ({ ...f, target_group: e.target.value }))} />
                <input className="filter-select" type="date" placeholder="Due date" onChange={e => setForm(f => ({ ...f, due_date: e.target.value }))} />
              </div>
              <button className="primary small" onClick={createCampaign}>Create</button>
              <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          )}
          <table className="data-table">
            <thead><tr><th>Title</th><th>Type</th><th>Target</th><th>Progress</th><th>Status</th><th>Due</th>{isAdmin && <th></th>}</tr></thead>
            <tbody>
              {campaigns.data.map(c => (
                <tr key={c.id}>
                  <td style={{ fontWeight: 600 }}>{c.title}</td>
                  <td><span className="pill medium">{c.campaign_type}</span></td>
                  <td className="muted">{c.target_group ?? "All"}</td>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <div style={{ width: 80, height: 6, background: "var(--border)", borderRadius: 3, overflow: "hidden" }}>
                        <div style={{ width: `${c.completion_pct}%`, height: "100%", background: c.completion_pct >= 90 ? "#22c55e" : c.completion_pct >= 50 ? "#f59e0b" : "#ef4444", borderRadius: 3 }} />
                      </div>
                      <span style={{ fontSize: 12 }}>{c.completion_pct}%</span>
                    </div>
                  </td>
                  <td><span className={`pill ${c.status === "completed" ? "low" : c.status === "active" ? "medium" : "high"}`}>{c.status}</span></td>
                  <td className="muted">{c.due_date ? fmtDate(c.due_date) : "—"}</td>
                  {isAdmin && <td><button className="ghost small" onClick={() => deleteItem(`/api/grc/training/campaigns/${c.id}`)}><Trash2 size={13} /></button></td>}
                </tr>
              ))}
              {campaigns.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No campaigns.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      {subtab === "phishing" && (
        <div>
          <div className="panel-header">
            <h3>Phishing Simulations</h3>
            <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Simulation</button>
          </div>
          {showForm && (
            <div className="card" style={{ marginBottom: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
                <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
                <select className="filter-select" onChange={e => setForm(f => ({ ...f, template_type: e.target.value }))}>
                  <option value="link">Link</option><option value="credential_harvest">Credential Harvest</option><option value="attachment">Attachment</option>
                </select>
                <input className="filter-select" type="number" placeholder="Target count" onChange={e => setForm(f => ({ ...f, target_count: parseInt(e.target.value) || 0 }))} />
              </div>
              <button className="primary small" onClick={createPhishing}>Create</button>
              <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          )}
          <table className="data-table">
            <thead><tr><th>Title</th><th>Type</th><th>Sent</th><th>Clicked</th><th>Reported</th><th>Click Rate</th><th>Report Rate</th><th>Status</th>{isAdmin && <th></th>}</tr></thead>
            <tbody>
              {phishing.data.map(s => (
                <tr key={s.id}>
                  <td style={{ fontWeight: 600 }}>{s.title}</td>
                  <td className="muted">{s.template_type}</td>
                  <td>{s.sent_count}</td>
                  <td style={{ color: s.clicked_count > 0 ? "#ef4444" : undefined }}>{s.clicked_count}</td>
                  <td style={{ color: s.reported_count > 0 ? "#22c55e" : undefined }}>{s.reported_count}</td>
                  <td><span className={`pill ${s.click_rate_pct > 20 ? "critical" : s.click_rate_pct > 10 ? "high" : "low"}`}>{s.click_rate_pct}%</span></td>
                  <td><span className={`pill ${s.report_rate_pct > 50 ? "low" : "medium"}`}>{s.report_rate_pct}%</span></td>
                  <td><span className={`pill ${s.status === "completed" ? "low" : s.status === "running" ? "medium" : "high"}`}>{s.status}</span></td>
                  {isAdmin && <td><button className="ghost small" onClick={() => deleteItem(`/api/grc/training/phishing/${s.id}`)}><Trash2 size={13} /></button></td>}
                </tr>
              ))}
              {phishing.data.length === 0 && <tr><td colSpan={9} className="muted" style={{ textAlign: "center" }}>No simulations.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── GRC 100%: Regulatory Change Management Tab ───────────────────────────────

type RegChange = { id: number; title: string; regulation: string; change_type: string; status: string; effective_date: string | null; assigned_to: string | null; source_url: string | null; created_at: string };

function RegulatoryTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const changes = useApi<RegChange[]>("/api/grc/regulatory", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function create() {
    try { await apiFetch("POST", "/api/grc/regulatory", token, form); show("Change logged", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function updateStatus(id: number, status: string) {
    try { await apiFetch("PATCH", `/api/grc/regulatory/${id}`, token, { status }); show("Updated", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete?")) return;
    try { await apiFetch("DELETE", `/api/grc/regulatory/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const statusColor: Record<string, string> = { identified: "medium", under_review: "high", action_required: "critical", implemented: "low", no_action: "medium" };

  return (
    <div>
      <div className="panel-header">
        <h3>Regulatory Change Management</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Add Change</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, regulation: e.target.value }))}>
              {["GDPR","CCPA","HIPAA","PCI-DSS","SOX","NIST","ISO27001","other"].map(r => <option key={r} value={r}>{r}</option>)}
            </select>
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, change_type: e.target.value }))}>
              <option value="amendment">Amendment</option><option value="new_regulation">New Regulation</option><option value="guidance">Guidance</option><option value="enforcement_action">Enforcement Action</option>
            </select>
            <input className="filter-select" type="date" placeholder="Effective date" onChange={e => setForm(f => ({ ...f, effective_date: e.target.value }))} />
            <input className="filter-select" placeholder="Assigned to" onChange={e => setForm(f => ({ ...f, assigned_to: e.target.value }))} />
            <input className="filter-select" placeholder="Source URL" onChange={e => setForm(f => ({ ...f, source_url: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Save</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th>Title</th><th>Regulation</th><th>Type</th><th>Effective</th><th>Status</th><th>Assigned To</th>{isAdmin && <th></th>}</tr></thead>
        <tbody>
          {changes.data.map(c => (
            <tr key={c.id}>
              <td style={{ fontWeight: 600 }}>{c.title}</td>
              <td><span className="pill medium">{c.regulation}</span></td>
              <td className="muted">{c.change_type}</td>
              <td className="muted">{c.effective_date ? fmtDate(c.effective_date) : "—"}</td>
              <td>
                {isAdmin ? (
                  <select className="filter-select" style={{ padding: "2px 6px", fontSize: 12 }} value={c.status} onChange={e => updateStatus(c.id, e.target.value)}>
                    {["identified","under_review","action_required","implemented","no_action"].map(s => <option key={s} value={s}>{s}</option>)}
                  </select>
                ) : <span className={`pill ${statusColor[c.status] || "medium"}`}>{c.status}</span>}
              </td>
              <td className="muted">{c.assigned_to ?? "—"}</td>
              {isAdmin && <td><button className="ghost small" onClick={() => del(c.id)}><Trash2 size={13} /></button></td>}
            </tr>
          ))}
          {changes.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No regulatory changes.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── GRC 100%: Vendor Contracts Tab ───────────────────────────────────────────

type VendorContractT = { id: number; vendor_id: number; contract_name: string; contract_type: string; contract_value: number | null; currency: string; start_date: string | null; end_date: string | null; auto_renewal: boolean; status: string; owner: string | null; days_to_expiry: number | null; expiry_warning: boolean; created_at: string };

function ContractsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const contracts = useApi<VendorContractT[]>("/api/grc/contracts", [], token, refresh);
  const vendors = useApi<any[]>("/api/grc/vendors", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function create() {
    try { await apiFetch("POST", "/api/grc/contracts", token, form); show("Contract created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete contract?")) return;
    try { await apiFetch("DELETE", `/api/grc/contracts/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const expiring = contracts.data.filter(c => c.expiry_warning && c.status === "active").length;
  const totalValue = contracts.data.reduce((sum, c) => sum + (c.contract_value || 0), 0);

  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginBottom: 16 }}>
        <div className="metric-card"><div className="metric-value">{contracts.data.length}</div><div className="metric-label">Total Contracts</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: expiring > 0 ? "#f59e0b" : undefined }}>{expiring}</div><div className="metric-label">Expiring Soon</div></div>
        <div className="metric-card"><div className="metric-value">${(totalValue / 1000).toFixed(0)}K</div><div className="metric-label">Total Value</div></div>
      </div>
      <div className="panel-header">
        <h3>Vendor Contracts</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Contract</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, vendor_id: parseInt(e.target.value) }))}>
              <option value="">Select vendor…</option>
              {vendors.data.map((v: any) => <option key={v.id} value={v.id}>{v.name}</option>)}
            </select>
            <input className="filter-select" placeholder="Contract name" onChange={e => setForm(f => ({ ...f, contract_name: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, contract_type: e.target.value }))}>
              <option value="msa">MSA</option><option value="nda">NDA</option><option value="sow">SOW</option><option value="dpa">DPA</option><option value="subscription">Subscription</option><option value="saas">SaaS</option>
            </select>
            <input className="filter-select" type="number" placeholder="Value (USD)" onChange={e => setForm(f => ({ ...f, contract_value: parseFloat(e.target.value) || null }))} />
            <input className="filter-select" type="date" placeholder="Start date" onChange={e => setForm(f => ({ ...f, start_date: e.target.value }))} />
            <input className="filter-select" type="date" placeholder="End date" onChange={e => setForm(f => ({ ...f, end_date: e.target.value }))} />
            <input className="filter-select" placeholder="Owner" onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} />
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
              <input type="checkbox" onChange={e => setForm(f => ({ ...f, auto_renewal: e.target.checked }))} /> Auto-renewal
            </label>
          </div>
          <button className="primary small" onClick={create}>Save</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th>Name</th><th>Type</th><th>Value</th><th>Start</th><th>Expiry</th><th>Days Left</th><th>Status</th><th>Owner</th>{isAdmin && <th></th>}</tr></thead>
        <tbody>
          {contracts.data.map(c => (
            <tr key={c.id} style={{ background: c.expiry_warning ? "rgba(245,158,11,0.05)" : undefined }}>
              <td style={{ fontWeight: 600 }}>{c.contract_name}</td>
              <td><span className="pill medium">{c.contract_type}</span></td>
              <td>{c.contract_value ? `$${c.contract_value.toLocaleString()} ${c.currency}` : "—"}</td>
              <td className="muted">{c.start_date ? fmtDate(c.start_date) : "—"}</td>
              <td className="muted">{c.end_date ? fmtDate(c.end_date) : "—"}</td>
              <td><span className={`pill ${c.days_to_expiry !== null && c.days_to_expiry <= 0 ? "critical" : c.expiry_warning ? "high" : "low"}`}>{c.days_to_expiry !== null ? c.days_to_expiry : "—"}</span></td>
              <td><span className={`pill ${c.status === "active" ? "low" : c.status === "expired" ? "critical" : "medium"}`}>{c.status}</span></td>
              <td className="muted">{c.owner ?? "—"}</td>
              {isAdmin && <td><button className="ghost small" onClick={() => del(c.id)}><Trash2 size={13} /></button></td>}
            </tr>
          ))}
          {contracts.data.length === 0 && <tr><td colSpan={9} className="muted" style={{ textAlign: "center" }}>No contracts.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── GRC 100%: Key Risk Indicators (KRI) Tab ──────────────────────────────────

type KRI = { id: number; name: string; category: string; current_value: number | null; threshold_green: number | null; threshold_amber: number | null; threshold_red: number | null; status: string; trend: string; owner: string | null; review_frequency: string; last_measured_at: string | null };

function KriTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const kris = useApi<KRI[]>("/api/grc/kri", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({});
  const [updating, setUpdating] = React.useState<number | null>(null);
  const [newValue, setNewValue] = React.useState("");

  async function create() {
    try { await apiFetch("POST", "/api/grc/kri", token, form); show("KRI created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function recordValue(id: number) {
    try { await apiFetch("PATCH", `/api/grc/kri/${id}`, token, { current_value: parseFloat(newValue) }); show("Value updated", "success"); setRefresh(v => v + 1); setUpdating(null); setNewValue(""); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete KRI?")) return;
    try { await apiFetch("DELETE", `/api/grc/kri/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const statusDot: Record<string, string> = { green: "#22c55e", amber: "#f59e0b", red: "#ef4444" };

  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginBottom: 16 }}>
        <div className="metric-card"><div className="metric-value" style={{ color: "#22c55e" }}>{kris.data.filter(k => k.status === "green").length}</div><div className="metric-label">On Target</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: "#f59e0b" }}>{kris.data.filter(k => k.status === "amber").length}</div><div className="metric-label">Warning</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: "#ef4444" }}>{kris.data.filter(k => k.status === "red").length}</div><div className="metric-label">Breached</div></div>
      </div>
      <div className="panel-header">
        <h3>Key Risk Indicators</h3>
        <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New KRI</button>
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, category: e.target.value }))}>
              {["operational","financial","compliance","strategic","technology"].map(c => <option key={c} value={c}>{c}</option>)}
            </select>
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, review_frequency: e.target.value }))}>
              <option value="monthly">Monthly</option><option value="weekly">Weekly</option><option value="daily">Daily</option><option value="quarterly">Quarterly</option>
            </select>
            <input className="filter-select" type="number" placeholder="Green threshold (≤)" onChange={e => setForm(f => ({ ...f, threshold_green: parseFloat(e.target.value) }))} />
            <input className="filter-select" type="number" placeholder="Amber threshold (≤)" onChange={e => setForm(f => ({ ...f, threshold_amber: parseFloat(e.target.value) }))} />
            <input className="filter-select" type="number" placeholder="Red threshold (≥)" onChange={e => setForm(f => ({ ...f, threshold_red: parseFloat(e.target.value) }))} />
            <input className="filter-select" placeholder="Owner" onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} />
            <input className="filter-select" placeholder="Metric source" onChange={e => setForm(f => ({ ...f, metric_source: e.target.value }))} />
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th></th><th>Name</th><th>Category</th><th>Current Value</th><th>Thresholds (G/A/R)</th><th>Trend</th><th>Owner</th><th>Last Measured</th>{isAdmin && <th></th>}</tr></thead>
        <tbody>
          {kris.data.map(k => (
            <tr key={k.id}>
              <td><div style={{ width: 10, height: 10, borderRadius: "50%", background: statusDot[k.status] ?? "#6b7280" }} /></td>
              <td style={{ fontWeight: 600 }}>{k.name}</td>
              <td><span className="pill medium">{k.category}</span></td>
              <td>
                {updating === k.id ? (
                  <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                    <input className="filter-select" style={{ width: 80 }} type="number" value={newValue} onChange={e => setNewValue(e.target.value)} />
                    <button className="primary small" onClick={() => recordValue(k.id)}>Set</button>
                    <button className="ghost small" onClick={() => setUpdating(null)}>✕</button>
                  </div>
                ) : (
                  <span style={{ cursor: "pointer" }} onClick={() => { setUpdating(k.id); setNewValue(String(k.current_value ?? "")); }}>
                    {k.current_value !== null ? k.current_value : <span className="muted">— set value</span>}
                  </span>
                )}
              </td>
              <td className="muted" style={{ fontSize: 12 }}>
                {k.threshold_green ?? "?"} / {k.threshold_amber ?? "?"} / {k.threshold_red ?? "?"}
              </td>
              <td>
                {k.trend === "improving" ? <TrendingDown size={14} style={{ color: "#22c55e" }} /> : k.trend === "worsening" ? <TrendingUp size={14} style={{ color: "#ef4444" }} /> : <MinusCircle size={14} className="muted" />}
                <span className="muted" style={{ fontSize: 11, marginLeft: 4 }}>{k.trend}</span>
              </td>
              <td className="muted">{k.owner ?? "—"}</td>
              <td className="muted">{k.last_measured_at ? fmtDate(k.last_measured_at) : "—"}</td>
              {isAdmin && <td><button className="ghost small" onClick={() => del(k.id)}><Trash2 size={13} /></button></td>}
            </tr>
          ))}
          {kris.data.length === 0 && <tr><td colSpan={9} className="muted" style={{ textAlign: "center" }}>No KRIs defined.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── GRC 100%: Executive / Board Report Tab ───────────────────────────────────

function ExecutiveTab({ token }: { token: string }) {
  const report = useApi<any>("/api/grc/executive-report", null, token);
  const r = report.data;
  if (report.loading) return <p className="muted">Loading executive report…</p>;
  if (!r) return <p className="muted">No data.</p>;

  const riskLevelColor: Record<string, string> = { Critical: "#7c3aed", High: "#ef4444", Medium: "#f59e0b", Low: "#22c55e" };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <h3 style={{ margin: 0 }}>Executive Risk &amp; Compliance Report</h3>
        <span className="muted" style={{ fontSize: 12 }}>Generated: {r.generated_at ? fmtDate(r.generated_at) : "now"}</span>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 20 }}>
        <div className="metric-card">
          <div className="metric-value" style={{ color: r.kri?.red > 0 ? "#ef4444" : undefined }}>{r.kri?.red ?? 0}</div>
          <div className="metric-label">KRIs Breached</div>
        </div>
        <div className="metric-card">
          <div className="metric-value" style={{ color: r.incidents?.open > 0 ? "#f59e0b" : undefined }}>{r.incidents?.open ?? 0}</div>
          <div className="metric-label">Open Incidents</div>
        </div>
        <div className="metric-card">
          <div className="metric-value">{r.policies?.pct ?? 0}%</div>
          <div className="metric-label">Policy Compliance</div>
        </div>
        <div className="metric-card">
          <div className="metric-value" style={{ color: r.audits?.overdue > 0 ? "#ef4444" : undefined }}>{r.audits?.overdue ?? 0}</div>
          <div className="metric-label">Overdue Audits</div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 20 }}>
        <div className="card">
          <h4 style={{ marginBottom: 12 }}>Risk Posture</h4>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            {Object.entries(r.risk_posture?.counts ?? {}).map(([level, cnt]) => (
              <div key={level} style={{ textAlign: "center", padding: "8px 16px", background: "var(--surface)", borderRadius: 8, border: `2px solid ${riskLevelColor[level] ?? "#6b7280"}` }}>
                <div style={{ fontWeight: 700, fontSize: 22, color: riskLevelColor[level] }}>{cnt as number}</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{level}</div>
              </div>
            ))}
          </div>
          {r.risk_posture?.total_ale_usd > 0 && (
            <div style={{ padding: "10px 14px", background: "rgba(239,68,68,0.08)", borderRadius: 8, borderLeft: "3px solid #ef4444" }}>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 2 }}>Total Annualized Loss Expectancy</div>
              <div style={{ fontWeight: 700, fontSize: 20 }}>${r.risk_posture.total_ale_usd.toLocaleString()}</div>
            </div>
          )}
        </div>

        <div className="card">
          <h4 style={{ marginBottom: 12 }}>Compliance by Framework</h4>
          {(r.compliance ?? []).map((fw: any) => (
            <div key={fw.framework} style={{ marginBottom: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 4 }}>
                <span style={{ fontWeight: 600 }}>{fw.framework}</span>
                <span style={{ color: fw.pct >= 80 ? "#22c55e" : fw.pct >= 50 ? "#f59e0b" : "#ef4444" }}>{fw.pct}%</span>
              </div>
              <div style={{ height: 6, background: "var(--border)", borderRadius: 3, overflow: "hidden" }}>
                <div style={{ width: `${fw.pct}%`, height: "100%", background: fw.pct >= 80 ? "#22c55e" : fw.pct >= 50 ? "#f59e0b" : "#ef4444", borderRadius: 3, transition: "width 0.3s" }} />
              </div>
            </div>
          ))}
          {(!r.compliance || r.compliance.length === 0) && <p className="muted">No frameworks configured.</p>}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
        <div className="card">
          <h4>Vendor Risk</h4>
          <div style={{ marginTop: 8 }}>
            <div style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", borderBottom: "1px solid var(--border)" }}>
              <span className="muted">High / Critical Vendors</span>
              <span style={{ fontWeight: 700, color: r.vendors?.high_risk > 0 ? "#ef4444" : undefined }}>{r.vendors?.high_risk ?? 0}</span>
            </div>
          </div>
        </div>
        <div className="card">
          <h4>KRI Status</h4>
          <div style={{ display: "flex", gap: 16, marginTop: 8 }}>
            <div style={{ textAlign: "center" }}><div style={{ fontWeight: 700, color: "#22c55e", fontSize: 20 }}>{r.kri?.green ?? 0}</div><div style={{ fontSize: 11, color: "var(--text-muted)" }}>Green</div></div>
            <div style={{ textAlign: "center" }}><div style={{ fontWeight: 700, color: "#f59e0b", fontSize: 20 }}>{r.kri?.amber ?? 0}</div><div style={{ fontSize: 11, color: "var(--text-muted)" }}>Amber</div></div>
            <div style={{ textAlign: "center" }}><div style={{ fontWeight: 700, color: "#ef4444", fontSize: 20 }}>{r.kri?.red ?? 0}</div><div style={{ fontSize: 11, color: "var(--text-muted)" }}>Red</div></div>
          </div>
        </div>
        <div className="card">
          <h4>Policies</h4>
          <div style={{ marginTop: 8 }}>
            <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
              <span className="muted">Total Policies</span><span style={{ fontWeight: 600 }}>{r.policies?.total ?? 0}</span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
              <span className="muted">Approved</span><span style={{ fontWeight: 600, color: "#22c55e" }}>{r.policies?.approved ?? 0}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Phase 8: APM View ─────────────────────────────────────────────────────────

function ApmView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function ApmServicesTab({ token }: { token: string }) {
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

function ApmTracesTab({ token }: { token: string }) {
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

function LogPipelinesTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

// ── Phase 9: Threat Graph View ────────────────────────────────────────────────

const _NODE_COLORS: Record<string, string> = {
  asset: "#3b82f6", alert: "#ef4444", behavior: "#f97316",
  technique: "#a855f7", correlation: "#ec4899",
};

function ThreatGraphView({ token }: { token: string }) {
  const [hours, setHours] = React.useState(24);
  const [refresh, setRefresh] = React.useState(0);
  const graph = useApi<ThreatGraph | null>(`/api/edr/threat-graph?hours=${hours}`, null, token, refresh);

  // Simple fixed-layout: assets (left), behaviors/alerts (center), techniques (right)
  function _layout(g: ThreatGraph) {
    const pos: Record<string, { x: number; y: number }> = {};
    const assets = g.nodes.filter(n => n.type === "asset");
    const middle = g.nodes.filter(n => n.type === "alert" || n.type === "behavior" || n.type === "correlation");
    const right = g.nodes.filter(n => n.type === "technique");

    const spacing = (count: number, i: number, total: number) =>
      total <= 1 ? 200 : 40 + (i / (total - 1)) * (400 - 80);

    assets.forEach((n, i) => { pos[n.id] = { x: 80, y: spacing(assets.length, i, assets.length) }; });
    middle.forEach((n, i) => { pos[n.id] = { x: 300, y: spacing(middle.length, i, middle.length) }; });
    right.forEach((n, i) => { pos[n.id] = { x: 520, y: spacing(right.length, i, right.length) }; });

    return pos;
  }

  if (!graph.data) {
    return (
      <div>
        <div className="panel-header">
          <h3>Threat Graph</h3>
          <select className="filter-select" value={hours} onChange={e => setHours(Number(e.target.value))}>
            <option value={6}>Last 6h</option>
            <option value={24}>Last 24h</option>
            <option value={72}>Last 72h</option>
          </select>
          <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
        </div>
        {graph.loading ? <p className="muted">Building graph…</p> : <p className="muted">No threat activity in the selected window.</p>}
      </div>
    );
  }

  const g = graph.data;
  const pos = _layout(g);
  const svgH = Math.max(460, g.nodes.length * 28);

  return (
    <div>
      <div className="panel-header">
        <h3>Threat Graph</h3>
        <div style={{ display: "flex", gap: 16, fontSize: 13 }}>
          <span><span style={{ color: _NODE_COLORS.asset }}>●</span> {g.asset_count} assets</span>
          <span><span style={{ color: _NODE_COLORS.alert }}>●</span> {g.alert_count} alerts</span>
          <span><span style={{ color: _NODE_COLORS.behavior }}>●</span> {g.event_count} events</span>
          <span><span style={{ color: _NODE_COLORS.technique }}>●</span> techniques</span>
        </div>
        <select className="filter-select" value={hours} onChange={e => { setHours(Number(e.target.value)); setRefresh(v => v + 1); }}>
          <option value={6}>Last 6h</option>
          <option value={24}>Last 24h</option>
          <option value={72}>Last 72h</option>
        </select>
        <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14} /></button>
      </div>

      <div className="card" style={{ overflow: "auto" }}>
        <svg width="640" height={svgH} style={{ display: "block", margin: "0 auto" }}>
          <defs>
            <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
              <path d="M0,0 L0,6 L8,3 z" fill="#94a3b8" />
            </marker>
          </defs>
          {/* Edges */}
          {g.edges.map((e, i) => {
            const s = pos[e.source];
            const t = pos[e.target];
            if (!s || !t) return null;
            return (
              <g key={i}>
                <line x1={s.x + 40} y1={s.y + 10} x2={t.x - 2} y2={t.y + 10}
                  stroke="#334155" strokeWidth={1.5} markerEnd="url(#arrow)" opacity={0.6} />
                <text x={(s.x + t.x) / 2 + 20} y={(s.y + t.y) / 2 + 8}
                  fontSize={9} fill="#64748b" textAnchor="middle">{e.label}</text>
              </g>
            );
          })}
          {/* Nodes */}
          {g.nodes.map(n => {
            const p = pos[n.id];
            if (!p) return null;
            const color = _NODE_COLORS[n.type] || "#64748b";
            return (
              <g key={n.id}>
                <rect x={p.x} y={p.y} width={80} height={20} rx={4}
                  fill={color} opacity={0.85} />
                <text x={p.x + 4} y={p.y + 14} fontSize={10} fill="#fff"
                  style={{ fontFamily: "monospace" }}>
                  {n.label.substring(0, 11)}
                </text>
                <title>{n.label}{n.ip ? ` (${n.ip})` : ""}{n.tactic ? ` — ${n.tactic}` : ""}</title>
              </g>
            );
          })}
          {/* Column labels */}
          {[{ x: 85, label: "Assets" }, { x: 300, label: "Events / Alerts" }, { x: 510, label: "Techniques" }].map(c => (
            <text key={c.label} x={c.x + 5} y={18} fontSize={11} fill="#64748b" fontWeight="600">{c.label}</text>
          ))}
        </svg>
      </div>

      {g.nodes.length === 0 && (
        <p className="muted" style={{ marginTop: 16 }}>No threat activity in the last {hours}h. Graph will populate as alerts and behavioral events are detected.</p>
      )}
    </div>
  );
}

// ── Phase 9: Policy Versions Panel ───────────────────────────────────────────

function PolicyVersionsPanel({ token, policyId, policyTitle }: { token: string; policyId: number; policyTitle: string }) {
  const [refresh] = React.useState(0);
  const versions = useApi<PolicyVersion[]>(`/api/grc/policies/${policyId}/versions`, [], token, refresh);
  const [diffView, setDiffView] = React.useState<PolicyDiff | null>(null);
  const [selected, setSelected] = React.useState<number[]>([]);
  const { show } = useToast();

  async function loadDiff() {
    if (selected.length !== 2) { show("Select exactly 2 versions to diff", "error"); return; }
    try {
      const d = await apiFetch("GET", `/api/grc/policies/${policyId}/versions/${selected[0]}/${selected[1]}/diff`, token) as PolicyDiff;
      setDiffView(d);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  if (diffView) {
    const lines = diffView.diff.split("\n");
    return (
      <div>
        <div style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 10 }}>
          <button className="ghost small" onClick={() => setDiffView(null)}><ChevronRight size={14} style={{ transform: "rotate(180deg)" }} />Back</button>
          <strong>v{diffView.v1.version_label} → v{diffView.v2.version_label}</strong>
          <span style={{ color: "#22c55e", fontSize: 13 }}>+{diffView.additions}</span>
          <span style={{ color: "#ef4444", fontSize: 13 }}>-{diffView.deletions}</span>
        </div>
        <div style={{ fontFamily: "monospace", fontSize: 12, background: "var(--surface-2)", borderRadius: 6, padding: 10, overflow: "auto", maxHeight: 400 }}>
          {lines.map((line, i) => (
            <div key={i} style={{
              background: line.startsWith("+") && !line.startsWith("+++") ? "rgba(34,197,94,0.15)" :
                          line.startsWith("-") && !line.startsWith("---") ? "rgba(239,68,68,0.15)" : undefined,
              color: line.startsWith("+") && !line.startsWith("+++") ? "#22c55e" :
                     line.startsWith("-") && !line.startsWith("---") ? "#ef4444" : undefined,
              padding: "1px 4px",
            }}>{line || " "}</div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
        <strong style={{ fontSize: 13 }}>Version History — {policyTitle}</strong>
        {selected.length === 2 && <button className="primary small" onClick={loadDiff}>View Diff</button>}
      </div>
      {versions.loading ? <p className="muted">Loading…</p> : versions.data.map(v => (
        <div key={v.id} style={{ display: "flex", alignItems: "center", gap: 10, padding: "6px 0", borderBottom: "1px solid var(--surface-2)" }}>
          <input type="checkbox" checked={selected.includes(v.id)}
            onChange={e => setSelected(s => e.target.checked ? [...s, v.id].slice(-2) : s.filter(x => x !== v.id))} />
          <span className="pill medium" style={{ minWidth: 40, textAlign: "center" }}>v{v.version_label}</span>
          <span style={{ flex: 1, fontSize: 13 }}>{v.change_notes || "No change notes"}</span>
          <span className="muted" style={{ fontSize: 12 }}>{v.content_length} chars</span>
          <span className="muted" style={{ fontSize: 12 }}>{v.changed_by}</span>
          <span className="muted" style={{ fontSize: 12 }}>{fmtDate(v.created_at)}</span>
        </div>
      ))}
      {!versions.loading && versions.data.length === 0 && <p className="muted" style={{ fontSize: 12 }}>No versions yet. Version history is created automatically when the policy is updated.</p>}
    </div>
  );
}

// ── Phase 9: Evidence File Upload ─────────────────────────────────────────────

function EvidenceUpload({ token, controlRef, auditId, onUploaded }: { token: string; controlRef?: string; auditId?: number; onUploaded?: () => void }) {
  const [uploading, setUploading] = React.useState(false);
  const [desc, setDesc] = React.useState("");
  const { show } = useToast();
  const inputRef = React.useRef<HTMLInputElement>(null);

  async function handleFile(files: FileList | null) {
    if (!files || files.length === 0) return;
    const file = files[0];
    setUploading(true);
    try {
      const form = new FormData();
      form.append("file", file);
      if (controlRef) form.append("control_ref", controlRef);
      if (auditId) form.append("audit_id", String(auditId));
      if (desc) form.append("description", desc);

      const r = await fetch(`${API_BASE}/api/upload/evidence`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: form,
      });
      if (!r.ok) { const t = await r.text(); throw new Error(t); }
      show("File uploaded", "success");
      setDesc("");
      onUploaded?.();
    } catch (e: unknown) { show((e as Error).message, "error"); }
    setUploading(false);
  }

  return (
    <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
      <input className="filter-select" placeholder="Description (optional)" value={desc}
        onChange={e => setDesc(e.target.value)} style={{ flex: 1 }} />
      <input ref={inputRef} type="file" style={{ display: "none" }}
        accept=".pdf,.png,.jpg,.jpeg,.gif,.txt,.csv,.docx,.xlsx,.zip"
        onChange={e => handleFile(e.target.files)} />
      <button className="ghost small" onClick={() => inputRef.current?.click()} disabled={uploading}>
        <Download size={13} />{uploading ? "Uploading…" : "Attach File"}
      </button>
    </div>
  );
}

// ── Phase 9: Asset Tags Panel (embedded in asset detail) ──────────────────────

function AssetTagsPanel({ token, assetId }: { token: string; assetId: number }) {
  const [refresh, setRefresh] = React.useState(0);
  const tags = useApi<AssetTag[]>(`/api/edr/assets/${assetId}/tags`, [], token, refresh);
  const { show } = useToast();
  const [newTag, setNewTag] = React.useState("");
  const [newVal, setNewVal] = React.useState("");
  const [newColor, setNewColor] = React.useState("#6366f1");

  async function addTag() {
    if (!newTag) return;
    try {
      await apiFetch("POST", `/api/edr/assets/${assetId}/tags`, token, { tag_name: newTag, tag_value: newVal, color: newColor });
      show("Tag added", "success");
      setNewTag(""); setNewVal("");
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function removeTag(id: number) {
    try {
      await apiFetch("DELETE", `/api/edr/assets/${assetId}/tags/${id}`, token);
      setRefresh(v => v + 1);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>
        {tags.data.map(t => (
          <span key={t.id} style={{ background: t.color, color: "#fff", borderRadius: 12, padding: "2px 10px", fontSize: 12, display: "flex", alignItems: "center", gap: 4 }}>
            {t.tag_name}{t.tag_value ? `: ${t.tag_value}` : ""}
            <button style={{ background: "none", border: "none", color: "#fff", cursor: "pointer", padding: 0 }} onClick={() => removeTag(t.id)}><X size={10} /></button>
          </span>
        ))}
        {tags.data.length === 0 && <span className="muted" style={{ fontSize: 12 }}>No tags</span>}
      </div>
      <div style={{ display: "flex", gap: 6 }}>
        <input className="filter-select" placeholder="Tag name" value={newTag} onChange={e => setNewTag(e.target.value)} style={{ width: 120 }} onKeyDown={e => e.key === "Enter" && addTag()} />
        <input className="filter-select" placeholder="Value (optional)" value={newVal} onChange={e => setNewVal(e.target.value)} style={{ width: 120 }} />
        <input type="color" value={newColor} onChange={e => setNewColor(e.target.value)} style={{ width: 32, padding: 2, borderRadius: 4 }} />
        <button className="ghost small" onClick={addTag}><Plus size={13} />Add</button>
      </div>
    </div>
  );
}

// ── Phase 9: APM Service Map ───────────────────────────────────────────────────

function ApmServiceMapTab({ token }: { token: string }) {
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

// ── Phase 9: Agent Commands Panel ─────────────────────────────────────────────

function AgentCommandsPanel({ token, assetId }: { token: string; assetId: number }) {
  const [refresh, setRefresh] = React.useState(0);
  const cmds = useApi<AgentCommand[]>(`/api/edr/agent/commands/${assetId}`, [], token, refresh);
  const { show } = useToast();

  const statusColor: Record<string, string> = { pending: "high", acknowledged: "medium", executed: "low", failed: "critical" };

  return (
    <div>
      <div className="panel-header">
        <h3 style={{ fontSize: 13 }}>Agent Commands</h3>
        <button className="ghost small" onClick={() => setRefresh(v => v + 1)}><RefreshCw size={12} /></button>
      </div>
      {cmds.data.length === 0 ? <p className="muted" style={{ fontSize: 12 }}>No commands issued.</p> : (
        <table className="data-table">
          <thead><tr><th>Command</th><th>Status</th><th>Issued</th><th>Executed</th></tr></thead>
          <tbody>
            {cmds.data.map(c => (
              <tr key={c.id}>
                <td><code style={{ fontSize: 12 }}>{c.command_type}</code></td>
                <td><span className={`pill ${statusColor[c.status] ?? "medium"}`}>{c.status}</span></td>
                <td className="muted">{fmtDate(c.created_at)}</td>
                <td className="muted">{fmtDate(c.executed_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

// ── Multi-Org Superadmin View ─────────────────────────────────────────────────

type OrgSummary = { id: number; name: string; slug: string; user_count: number; created_at: string };
type OrgUser = { id: number; email: string; full_name: string; role: string; is_active: boolean; created_at: string };

function MultiOrgView({ token }: { token: string }) {
  const [refresh, setRefresh] = React.useState(0);
  const orgs = useApi<OrgSummary[]>("/api/admin/superadmin/organizations", [], token, refresh);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [orgUsers, setOrgUsers] = React.useState<Record<number, OrgUser[]>>({});
  const [newOrgName, setNewOrgName] = React.useState("");
  const { toast, show, clear } = useToast();

  async function createOrg() {
    if (!newOrgName.trim()) return;
    try {
      await apiFetch("POST", "/api/admin/superadmin/organizations", token, { name: newOrgName.trim() });
      setNewOrgName(""); setRefresh(v => v + 1); show("Organization created", "success");
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function deleteOrg(id: number, name: string) {
    if (!confirm(`Delete organization "${name}"? This will cascade-delete all data.`)) return;
    try {
      await apiFetch("DELETE", `/api/admin/superadmin/organizations/${id}`, token);
      setRefresh(v => v + 1); show("Organization deleted", "success");
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function loadUsers(orgId: number) {
    if (orgUsers[orgId]) { setExpanded(e => e === orgId ? null : orgId); return; }
    try {
      const users = await apiFetch("GET", `/api/admin/superadmin/organizations/${orgId}/users`, token) as OrgUser[];
      setOrgUsers(prev => ({ ...prev, [orgId]: users }));
      setExpanded(orgId);
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  async function updateUser(userId: number, orgId: number, patch: Partial<{ role: string; organization_id: number; is_active: boolean }>) {
    try {
      await apiFetch("PATCH", `/api/admin/superadmin/users/${userId}`, token, patch);
      const users = await apiFetch("GET", `/api/admin/superadmin/organizations/${orgId}/users`, token) as OrgUser[];
      setOrgUsers(prev => ({ ...prev, [orgId]: users }));
      show("User updated", "success");
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      {toast && <Toast message={toast.message} type={toast.type} onClose={clear} />}
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-title"><h2>Organizations</h2><span>{orgs.data.length} total</span></div>
        <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
          <input className="filter-select" placeholder="New organization name…" value={newOrgName} onChange={e => setNewOrgName(e.target.value)} onKeyDown={e => e.key === "Enter" && createOrg()} style={{ flex: 1 }} />
          <button className="primary small" onClick={createOrg}><Plus size={14} />Create</button>
        </div>
        <table className="edr-proc-table">
          <thead><tr className="edr-proc-head"><th>Name</th><th>Slug</th><th>Users</th><th>Created</th><th></th></tr></thead>
          <tbody>
            {orgs.data.map(org => (
              <React.Fragment key={org.id}>
                <tr className="edr-proc-row" style={{ cursor: "pointer" }} onClick={() => loadUsers(org.id)}>
                  <td style={{ fontWeight: 600 }}>{org.name}</td>
                  <td className="muted"><code>{org.slug}</code></td>
                  <td><span className="pill low">{org.user_count} users</span></td>
                  <td className="muted">{fmtDate(org.created_at)}</td>
                  <td style={{ display: "flex", gap: 6 }}>
                    {org.id !== 1 && <button className="icon-btn danger" onClick={e => { e.stopPropagation(); deleteOrg(org.id, org.name); }}><Trash2 size={13} /></button>}
                    {expanded === org.id ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </td>
                </tr>
                {expanded === org.id && orgUsers[org.id] && (
                  <tr>
                    <td colSpan={5} style={{ padding: 0 }}>
                      <div style={{ padding: "10px 16px 14px", background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}>
                        <table className="edr-proc-table" style={{ marginBottom: 0 }}>
                          <thead><tr className="edr-proc-head"><th>Email</th><th>Name</th><th>Role</th><th>Active</th></tr></thead>
                          <tbody>
                            {orgUsers[org.id].map(u => (
                              <tr key={u.id} className="edr-proc-row">
                                <td style={{ fontSize: 12 }}>{u.email}</td>
                                <td style={{ fontSize: 12 }}>{u.full_name}</td>
                                <td>
                                  <select className="filter-select" style={{ fontSize: 11, padding: "2px 4px" }} value={u.role}
                                    onChange={e => updateUser(u.id, org.id, { role: e.target.value })}>
                                    {["Analyst", "Admin", "Superadmin"].map(r => <option key={r}>{r}</option>)}
                                  </select>
                                </td>
                                <td>
                                  <input type="checkbox" checked={u.is_active} onChange={e => updateUser(u.id, org.id, { is_active: e.target.checked })} />
                                </td>
                              </tr>
                            ))}
                            {orgUsers[org.id].length === 0 && <tr><td colSpan={4} className="muted">No users in this organization.</td></tr>}
                          </tbody>
                        </table>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
            {orgs.data.length === 0 && <tr><td colSpan={5} className="muted" style={{ textAlign: "center", padding: 24 }}>No organizations found.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ── Datadog 100%: Deployments Tab ────────────────────────────────────────────

type DeploymentT = { id: number; service_name: string; version: string; environment: string; deployed_by: string | null; commit_sha: string | null; description: string | null; deploy_time: string };

function DeploymentsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function ErrorTrackingTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function RumTab({ token }: { token: string }) {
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

function DbMonTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function IntegrationsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

// ── Datadog 100%: On-Call View ────────────────────────────────────────────────

type OncallScheduleT = { id: number; name: string; timezone: string; escalation_policy_name: string | null; layers: any[]; created_at: string };
type OncallPageT = { id: number; schedule_id: number | null; title: string; severity: string; notified_user: string | null; status: string; acknowledged_at: string | null; resolved_at: string | null; created_at: string };
type EscalationPolicyT = { id: number; name: string; description: string | null; steps: any[]; repeat_count: number };

function OnCallView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [tab, setTab] = React.useState<"overview" | "schedules" | "policies" | "pages">("overview");
  return (
    <div>
      <div className="tab-bar">
        <button className={tab === "overview" ? "active" : ""} onClick={() => setTab("overview")}><BarChart3 size={15} />Overview</button>
        <button className={tab === "schedules" ? "active" : ""} onClick={() => setTab("schedules")}><Users size={15} />Schedules</button>
        <button className={tab === "policies" ? "active" : ""} onClick={() => setTab("policies")}><Layers size={15} />Escalation Policies</button>
        <button className={tab === "pages" ? "active" : ""} onClick={() => setTab("pages")}><Bell size={15} />Pages</button>
      </div>
      {tab === "overview" && <OnCallOverviewTab token={token} />}
      {tab === "schedules" && <OnCallSchedulesTab token={token} isAdmin={isAdmin} />}
      {tab === "policies" && <OnCallPoliciesTab token={token} isAdmin={isAdmin} />}
      {tab === "pages" && <OnCallPagesTab token={token} isAdmin={isAdmin} />}
    </div>
  );
}

function OnCallOverviewTab({ token }: { token: string }) {
  const ov = useApi<any>("/api/oncall/overview", null, token);
  const d = ov.data;
  if (!d) return <p className="muted">Loading…</p>;
  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginBottom: 20 }}>
        <div className="metric-card"><div className="metric-value">{d.total_schedules}</div><div className="metric-label">Schedules</div></div>
        <div className="metric-card"><div className="metric-value" style={{ color: d.open_pages > 0 ? "#ef4444" : undefined }}>{d.open_pages}</div><div className="metric-label">Open Pages</div></div>
        <div className="metric-card"><div className="metric-value">{d.current_oncall?.length ?? 0}</div><div className="metric-label">Active Rotations</div></div>
      </div>
      <h3 style={{ marginBottom: 12 }}>Currently On-Call</h3>
      {d.current_oncall?.length === 0 && <p className="muted">No schedules configured.</p>}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
        {(d.current_oncall ?? []).map((item: any) => (
          <div key={item.schedule} className="card" style={{ padding: "14px 16px" }}>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 4 }}>{item.schedule}</div>
            <div style={{ fontWeight: 700, fontSize: 16 }}>{item.user ?? <span className="muted">No one</span>}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function OnCallSchedulesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const schedules = useApi<OncallScheduleT[]>("/api/oncall/schedules", [], token, refresh);
  const policies = useApi<EscalationPolicyT[]>("/api/oncall/policies", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [layerForm, setLayerForm] = React.useState<Record<string, any>>({});
  const [showLayerForm, setShowLayerForm] = React.useState<number | null>(null);
  const [form, setForm] = React.useState<Record<string, any>>({});

  async function create() {
    try { await apiFetch("POST", "/api/oncall/schedules", token, form); show("Schedule created", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({}); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete schedule?")) return;
    try { await apiFetch("DELETE", `/api/oncall/schedules/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function addLayer(scheduleId: number) {
    try {
      await apiFetch("POST", `/api/oncall/schedules/${scheduleId}/layers`, token, { ...layerForm, users: layerForm.users ? layerForm.users.split(",").map((u: string) => u.trim()) : [] });
      show("Layer added", "success"); setRefresh(v => v + 1); setShowLayerForm(null); setLayerForm({});
    } catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function rotate(layerId: number) {
    try { await apiFetch("POST", `/api/oncall/layers/${layerId}/rotate`, token, {}); show("Rotated", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>On-Call Schedules</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Schedule</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Schedule name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" placeholder="Timezone (e.g. UTC)" onChange={e => setForm(f => ({ ...f, timezone: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, escalation_policy_id: parseInt(e.target.value) || null }))}>
              <option value="">No escalation policy</option>
              {policies.data.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {schedules.data.map(s => (
        <div key={s.id} className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }} onClick={() => setExpanded(expanded === s.id ? null : s.id)}>
            <div>
              <span style={{ fontWeight: 700 }}>{s.name}</span>
              <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>{s.timezone}</span>
              {s.escalation_policy_name && <span className="pill medium" style={{ marginLeft: 8, fontSize: 11 }}>{s.escalation_policy_name}</span>}
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              {s.layers[0]?.current_user && <span style={{ fontSize: 13 }}><strong>On-call:</strong> {s.layers[0].current_user}</span>}
              {expanded === s.id ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            </div>
          </div>
          {expanded === s.id && (
            <div style={{ marginTop: 12 }}>
              {s.layers.map((l: any) => (
                <div key={l.id} style={{ padding: "10px 12px", background: "var(--surface)", borderRadius: 6, marginBottom: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <span style={{ fontWeight: 600 }}>{l.name}</span>
                      <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>{l.rotation_type}</span>
                      <span style={{ marginLeft: 8, fontSize: 12 }}>Rotation: {l.users.join(", ") || "No users"}</span>
                    </div>
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <span style={{ fontSize: 12 }}><strong>Now:</strong> <span style={{ color: "#22c55e" }}>{l.current_user ?? "—"}</span></span>
                      {isAdmin && <button className="ghost small" onClick={() => rotate(l.id)}>Rotate</button>}
                    </div>
                  </div>
                </div>
              ))}
              {isAdmin && (
                <div style={{ marginTop: 8 }}>
                  {showLayerForm === s.id ? (
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                      <input className="filter-select" style={{ width: 150 }} placeholder="Layer name" onChange={e => setLayerForm(f => ({ ...f, name: e.target.value }))} />
                      <select className="filter-select" style={{ width: 120 }} onChange={e => setLayerForm(f => ({ ...f, rotation_type: e.target.value }))}>
                        <option value="weekly">Weekly</option><option value="daily">Daily</option>
                      </select>
                      <input className="filter-select" style={{ flex: 1 }} placeholder="Users (comma-separated emails)" onChange={e => setLayerForm(f => ({ ...f, users: e.target.value }))} />
                      <button className="primary small" onClick={() => addLayer(s.id)}>Add</button>
                      <button className="ghost small" onClick={() => setShowLayerForm(null)}>✕</button>
                    </div>
                  ) : (
                    <div style={{ display: "flex", gap: 8 }}>
                      <button className="ghost small" onClick={() => setShowLayerForm(s.id)}><Plus size={13} />Add Layer</button>
                      <button className="ghost small" style={{ color: "#ef4444" }} onClick={() => del(s.id)}><Trash2 size={13} />Delete Schedule</button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      ))}
      {schedules.data.length === 0 && <p className="muted">No schedules.</p>}
    </div>
  );
}

function OnCallPoliciesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const policies = useApi<EscalationPolicyT[]>("/api/oncall/policies", [], token, refresh);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ steps: [{ delay_minutes: 5, notify: [] }] });

  async function create() {
    try { await apiFetch("POST", "/api/oncall/policies", token, form); show("Policy created", "success"); setRefresh(v => v + 1); setShowForm(false); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function del(id: number) {
    if (!confirm("Delete policy?")) return;
    try { await apiFetch("DELETE", `/api/oncall/policies/${id}`, token); show("Deleted", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  return (
    <div>
      <div className="panel-header">
        <h3>Escalation Policies</h3>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />New Policy</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Policy name" onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className="filter-select" type="number" placeholder="Repeat count (0=no repeat)" onChange={e => setForm(f => ({ ...f, repeat_count: parseInt(e.target.value) || 0 }))} />
          </div>
          <button className="primary small" onClick={create}>Create</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      {policies.data.map(p => (
        <div key={p.id} className="card" style={{ marginBottom: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
            <span style={{ fontWeight: 700 }}>{p.name}</span>
            {p.repeat_count > 0 && <span className="muted" style={{ fontSize: 12 }}>Repeats {p.repeat_count}×</span>}
            {isAdmin && <button className="ghost small" onClick={() => del(p.id)}><Trash2 size={13} /></button>}
          </div>
          {p.steps.map((step: any, i: number) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, padding: "4px 0", borderTop: "1px solid var(--border)" }}>
              <span className="pill medium">Step {i + 1}</span>
              <span className="muted">Wait {step.delay_minutes ?? 0} min →</span>
              <span>Notify: {(step.notify || []).join(", ") || step.type || "on-call user"}</span>
            </div>
          ))}
          {p.steps.length === 0 && <p className="muted" style={{ fontSize: 12 }}>No steps defined.</p>}
        </div>
      ))}
      {policies.data.length === 0 && <p className="muted">No escalation policies.</p>}
    </div>
  );
}

function OnCallPagesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const [refresh, setRefresh] = React.useState(0);
  const { show } = useToast();
  const [statusFilter, setStatusFilter] = React.useState("fired");
  const pages = useApi<OncallPageT[]>(`/api/oncall/pages?status=${statusFilter}`, [], token, refresh);
  const schedules = useApi<OncallScheduleT[]>("/api/oncall/schedules", [], token);
  const [showForm, setShowForm] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, any>>({ severity: "critical" });

  async function fire() {
    try { await apiFetch("POST", "/api/oncall/pages", token, form); show("Page fired", "success"); setRefresh(v => v + 1); setShowForm(false); setForm({ severity: "critical" }); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function ack(id: number) {
    try { await apiFetch("PATCH", `/api/oncall/pages/${id}`, token, { status: "acknowledged" }); show("Acknowledged", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }
  async function resolve(id: number) {
    try { await apiFetch("PATCH", `/api/oncall/pages/${id}`, token, { status: "resolved" }); show("Resolved", "success"); setRefresh(v => v + 1); }
    catch (e: unknown) { show((e as Error).message, "error"); }
  }

  const sevColor: Record<string, string> = { critical: "critical", high: "high", warning: "medium", info: "low" };

  return (
    <div>
      <div className="panel-header">
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>Pages</h3>
          <select className="filter-select" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
            <option value="fired">Fired</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option>
          </select>
        </div>
        {isAdmin && <button className="primary small" onClick={() => setShowForm(v => !v)}><Plus size={14} />Fire Page</button>}
      </div>
      {showForm && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10, marginBottom: 10 }}>
            <input className="filter-select" placeholder="Title" onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
              <option value="critical">Critical</option><option value="high">High</option><option value="warning">Warning</option><option value="info">Info</option>
            </select>
            <select className="filter-select" onChange={e => setForm(f => ({ ...f, schedule_id: parseInt(e.target.value) || null }))}>
              <option value="">No schedule (manual)</option>
              {schedules.data.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
            <input className="filter-select" style={{ gridColumn: "1 / -1" }} placeholder="Body (optional)" onChange={e => setForm(f => ({ ...f, body: e.target.value }))} />
          </div>
          <button className="primary small" onClick={fire}>Fire</button>
          <button className="ghost small" style={{ marginLeft: 8 }} onClick={() => setShowForm(false)}>Cancel</button>
        </div>
      )}
      <table className="data-table">
        <thead><tr><th>Title</th><th>Severity</th><th>Notified</th><th>Status</th><th>Fired</th><th>Ack'd</th><th></th></tr></thead>
        <tbody>
          {pages.data.map(p => (
            <tr key={p.id}>
              <td style={{ fontWeight: 600 }}>{p.title}</td>
              <td><span className={`pill ${sevColor[p.severity] || "medium"}`}>{p.severity}</span></td>
              <td className="muted">{p.notified_user ?? "—"}</td>
              <td><span className={`pill ${p.status === "fired" ? "critical" : p.status === "acknowledged" ? "high" : "low"}`}>{p.status}</span></td>
              <td className="muted">{fmtDate(p.created_at)}</td>
              <td className="muted">{p.acknowledged_at ? fmtDate(p.acknowledged_at) : "—"}</td>
              <td>
                {p.status === "fired" && <button className="ghost small" onClick={() => ack(p.id)}>Ack</button>}
                {p.status !== "resolved" && <button className="ghost small" style={{ marginLeft: 4 }} onClick={() => resolve(p.id)}>Resolve</button>}
              </td>
            </tr>
          ))}
          {pages.data.length === 0 && <tr><td colSpan={7} className="muted" style={{ textAlign: "center" }}>No pages.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

// ── CrowdStrike 100% View ─────────────────────────────────────────────────────

const CS_GRADE_COLOR: Record<string, string> = { A: "#22c55e", B: "#4ade80", C: "#facc15", D: "#fb923c", F: "#ef4444" };

function CrowdStrikeView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

function CsOverviewTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function YaraTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function IdentityTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function DeviceControlTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function ZtaTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function FirewallTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function RansomwareTab({ token, showToast }: { token: string; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

function CsBehaviorTab({ token, isAdmin, showToast }: { token: string; isAdmin: boolean; showToast: (m: string, t?: "success"|"error"|"info") => void }) {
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

// ── Entry point ───────────────────────────────────────────────────────────────

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode><App /></React.StrictMode>
);
