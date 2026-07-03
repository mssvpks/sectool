// Types

export type User = { id: number; email: string; full_name: string; role: string; organization_id: number };
export type AuthResponse = { access_token: string; user: User };
export type Overview = { total_assets: number; online_agents: number; critical_findings: number; open_alerts: number; avg_cpu: number; avg_memory: number; software_packages: number; open_incidents: number };
export type Asset = { id: number; hostname: string; ip_address: string; os_name: string; owner: string; environment: string; criticality: string; agent_status: string; last_seen: string };
export type Finding = {
  id: number; cve: string; package_name: string; severity: string; cvss: number; status: string;
  description: string; asset_id: number; asset_hostname?: string; asset_criticality?: string;
  asset_environment?: string; assigned_to?: string; due_date?: string; risk_score?: number;
  remediation_notes?: string; remediated_at?: string; verified_at?: string; sla_status?: string;
  cve_detail?: { description: string; cvss_v3?: number; cvss_v2?: number; severity?: string; vector_string?: string; published_at?: string };
};
export type Alert = { id: number; title: string; severity: string; source: string; status: string; details: string; asset_hostname: string; created_at: string };
export type Telemetry = { id: number; cpu_percent: number; memory_percent: number; disk_percent: number; process_count: number; network_connections: number; captured_at: string };
export type Software = { id: number; asset_id: number; name: string; version: string; vendor: string };
export type Rule = { id: number; name: string; source: string; severity: string; metric: string; operator: string; threshold: number; enabled: boolean };
export type Incident = { id: number; title: string; severity: string; status: string; owner: string; summary: string; created_at: string };
export type EnrollmentKey = { id: number; name: string; prefix: string; is_active: boolean; created_at: string; token?: string };
export type Report = { top_risks: string[]; asset_count_by_criticality: Record<string, number>; alert_count_by_severity: Record<string, number>; finding_count_by_severity: Record<string, number> };
export type CisHost = { id: number; name: string; hostname: string; port: number; username: string; os_type: string; description?: string; notify_email?: string; schedule_cron?: string; schedule_enabled: boolean; jump_host_id?: number; jump_host_name?: string; last_audit_status?: string; last_audit_at?: string; last_score?: string };
export type CisAudit = { id: number; host_id: number; host_name?: string; started_at: string; finished_at?: string; status: string; total: number; passed: number; failed: number; warned: number; score_pct?: string; triggered_by: string; error_message?: string; raw_json?: string; log_output?: string };
export type AdminUser = { id: number; email: string; full_name: string; role: string; is_active: boolean; organization_id: number; created_at: string };
export type DbConfig = { host: string; port: number; name: string; user: string; password: string; ssl_mode: string; source: string };
export type SmtpConfig = { id?: number; smtp_host: string; smtp_port: number; smtp_username: string; smtp_password?: string; from_address: string; use_tls: boolean };
export type ProcessInfo = { id: number; pid: number; name: string; exe_path: string; cmd_line: string; parent_pid?: number; parent_name: string; username: string; cpu_percent: number; memory_mb: number; captured_at: string };
export type NetworkFlow = { id: number; local_addr: string; local_port: number; remote_addr: string; remote_port: number; protocol: string; state: string; pid?: number; process_name: string; captured_at: string };
export type FimEvent = { id: number; asset_id: number; asset_hostname: string; path: string; event_type: string; file_hash: string; captured_at: string };
export type ThreatIOC = { id: number; ioc_type: string; value: string; description?: string; severity: string; source: string; active: boolean; created_by: string; created_at: string };
export type ThreatHit = { id: number; matched_value: string; matched_at: string; reviewed: boolean; reviewed_by?: string; ioc: ThreatIOC; asset_hostname: string; asset_id: number; context: Record<string, unknown> };
export type ResponseAction = { id: number; asset_id: number; asset_hostname?: string; action_type: string; target?: string; parameters: Record<string, unknown>; status: string; initiated_by: string; initiated_at: string; completed_at?: string; result?: string };
export type EdrStats = { active_iocs: number; open_threats: number; fim_events: number; pending_actions: number };
export type LogEntry = { id: number; source: string; level: string; message: string; timestamp: string; asset_id?: number; structured: Record<string, unknown> };
export type LogStats = { total: number; by_level: Record<string, number>; hours: number };
export type MetricSeries = { id: number; name: string; unit?: string; description?: string; tags: Record<string, string>; created_at: string; latest?: number };
export type MetricPoint = { timestamp: string; value: number };
export type ObsAlertRule = { id: number; name: string; operator: string; threshold: number; severity: string; enabled: boolean; series_id: number; series_name: string; series_unit?: string };
export type DashboardSummary = { id: number; name: string; description?: string; created_by: string; created_at: string; widget_count: number };
export type Widget = { id: number; widget_type: string; title: string; config: Record<string, unknown>; position: number; width: number; data: unknown };
export type DashboardDetail = { id: number; name: string; description?: string; created_by: string; created_at: string; widgets: Widget[] };

// Phase 5 types

export type GrcRisk = { id: number; title: string; description?: string; category: string; likelihood: number; impact: number; risk_score: number; residual_score?: number; status: string; treatment?: string; treatment_plan?: string; treatment_requested_by?: string; treatment_review_status?: string; treatment_reviewed_by?: string; treatment_reviewed_at?: string; treatment_review_notes?: string; owner?: string; review_date?: string; created_by: string; created_at: string };
export type GrcPolicy = { id: number; title: string; category: string; version: string; status: string; owner?: string; content?: string; approved_by?: string; approved_at?: string; effective_date?: string; review_date?: string; created_by: string; created_at: string };
export type GrcFramework = { id: number; name: string; version: string; description?: string; control_count: number };
export type GrcControl = { id: number; control_ref: string; domain: string; title: string; description?: string; status: string; implementation_notes?: string; owner?: string; last_tested?: string; test_result?: string; evidence_ref?: string };
export type GrcAudit = { id: number; name: string; framework_id?: number; framework_name?: string; audit_type: string; status: string; scope?: string; lead_auditor?: string; start_date?: string; end_date?: string; conclusion?: string; created_by: string; finding_count: number; open_findings: number };
export type GrcAuditFinding = { id: number; audit_id: number; title: string; severity: string; description?: string; recommendation?: string; status: string; remediation_due?: string };
export type GrcVendor = { id: number; name: string; category: string; website?: string; data_access_level: string; criticality: string; status: string; contact_name?: string; contact_email?: string; contract_expiry?: string; risk_score?: number; notes?: string; created_by: string; assessment_count: number };
export type GrcOverview = { risk_counts: Record<string, number>; policy_counts: Record<string, number>; open_audit_findings: number; high_risk_vendors: number; framework_compliance: { framework: string; total: number; implemented: number; pct: number }[]; risk_heatmap: { likelihood: number; impact: number; count: number }[] };
export type FrameworkStats = { total: number; implemented: number; in_progress: number; not_applicable: number; not_started: number; compliance_pct: number };
export type SLO = { id: number; name: string; description?: string; service_name: string; slo_type: string; target_percent: number; window_days: number; series_id?: number; status: string; current_value?: number; error_budget_remaining?: number; created_by: string; created_at: string };
export type SyntheticCheck = { id: number; name: string; check_type: string; target_url: string; interval_minutes: number; timeout_seconds: number; expected_status: number; keyword_match?: string; enabled: boolean; last_checked_at?: string; last_status?: string; last_latency_ms?: number; consecutive_failures: number; created_by: string };
export type ThreatFeed = { id: number; name: string; source_type: string; source_url?: string; description?: string; last_sync_at?: string; indicator_count: number; active: boolean; created_by: string; created_at: string };
export type MitreTactic = { id: number; tactic_id: string; name: string; description?: string; url?: string };
export type MitreTechnique = { id: number; technique_id: string; name: string; tactic_ids: string[]; is_subtechnique: boolean; url?: string };
export type MitreCoverage = { techniques_observed: number; total_techniques: number; tactic_hit_counts: Record<string, number>; technique_coverage: { technique_id: string; name: string; tactic_ids: string[]; is_subtechnique: boolean; hit_count: number }[] };
export type PostureScore = { total_score: number; grade: string; components: Record<string, number>; details: Record<string, number | string>; trend: string };
export type PatchRecord = { id: number; asset_id: number; cve?: string; package_name: string; installed_version: string; patched_version?: string; status: string; priority: string; scheduled_at?: string; applied_at?: string; applied_by?: string; notes?: string; created_at: string };
export type DiscoveredHost = { id: number; ip_address: string; hostname?: string; open_ports: number[]; os_guess?: string; is_enrolled: boolean; first_seen: string; last_seen: string; scan_id?: string };
export type Playbook = { id: number; name: string; description?: string; trigger_type: string; enabled: boolean; steps: { title: string; description: string; auto?: boolean }[]; created_by: string; created_at: string };
export type IncidentTimelineEntry = { id: number; event_type: string; body: string; author_email: string; created_at: string };
export type SearchResults = { assets: { id: number; hostname: string; ip_address: string; os_name: string }[]; findings: { id: number; cve: string; package_name: string; severity: string }[]; alerts: { id: number; title: string; severity: string; asset_hostname: string }[]; incidents: { id: number; title: string; severity: string; status: string }[] };
export type WebhookConfig = { id: number; name: string; url: string; enabled: boolean; notify_critical: boolean; notify_high: boolean; notify_medium: boolean; created_at?: string };

// New Phase 6 types
export type VulnException = { id: number; finding_id: number; reason: string; exception_type: string; requested_by: string; approved_by?: string; approved_at?: string; expires_at?: string; status: string; created_at: string };
export type EvidenceFile = { id: number; control_ref?: string; audit_id?: number; name: string; file_type: string; url?: string; description?: string; uploaded_by: string; created_at: string };
export type PlaybookRun = { id: number; playbook_id: number; trigger_type: string; trigger_ref?: string; status: string; steps_result: { step: number; title: string; status: string; output: string }[]; started_by: string; started_at: string; completed_at?: string };
export type ApiKey = { id: number; name: string; prefix: string; created_by: string; is_active: boolean; created_at: string; expires_at?: string; last_used_at?: string; key?: string };
export type AuditLogEntry = { id: number; user_email?: string; method: string; path: string; status_code: number; ip_address?: string; created_at: string };
export type OidcConfig = { id?: number; enabled: boolean; provider_name: string; issuer_url: string; client_id: string; redirect_uri: string; scopes: string; default_role?: string; group_claim?: string; group_role_map_json?: string; updated_at?: string };
export type ProcessNode = { pid: number; name: string; exe_path?: string; cmd_line?: string; username?: string; cpu_percent: number; memory_mb: number; parent_pid?: number; children: ProcessNode[] };
export type WsNotification = { event: string; data: Record<string, unknown> };

// Phase 8 types
export type ScanTarget = { id: number; name: string; target_type: string; host: string; port: number; username?: string; credential_type: string; last_scan_at?: string; last_scan_status?: string; enabled: boolean; created_by: string; created_at: string };
export type ScanResult = { id: number; target_id: number; scan_type: string; status: string; findings_count?: number; high_count?: number; medium_count?: number; error_message?: string; triggered_by: string; started_at?: string; finished_at?: string; data?: Record<string, unknown> };
export type BehaviorRule = { id?: number; name: string; description?: string; rule_type: string; severity: string; mitre_technique?: string; enabled: boolean; builtin: boolean; conditions: { field: string; op: string; value: unknown }[] };
export type BehaviorEvent = { id: number; asset_id: number; rule_name: string; event_type: string; severity: string; mitre_technique?: string; reviewed: boolean; reviewed_by?: string; details: Record<string, unknown>; created_at: string };
export type CorrelatedAlert = { id: number; title: string; description: string; severity: string; status: string; tactic?: string; alert_ids: number[]; behavior_event_ids: number[]; asset_ids: number[]; incident_id?: number; created_at: string; resolved_at?: string };
export type WorkflowTemplate = { id: number; name: string; description?: string; trigger_type: string; steps: { title: string; description: string; assignee_role?: string; sla_hours?: number }[]; enabled: boolean; created_by: string; created_at: string };
export type WorkflowInstance = { id: number; template_id: number; template_name?: string; ref_type?: string; ref_id?: number; status: string; current_step: number; steps_state: { step: number; title: string; status: string; acted_by?: string; acted_at?: string; note?: string }[]; created_by: string; created_at: string; completed_at?: string };
// Qualys 100% types
export type EpssEntry = { cve_id: string; epss_probability: number | null; epss_percentile: number | null; score_date?: string };
export type NetworkScanJob = { id: number; name: string; target: string; scan_type: string; status: string; hosts_discovered: number; open_ports_found: number; triggered_by: string; created_at: string; finished_at?: string; error_message?: string };
export type NetworkHost = { id: number; ip_address: string; hostname?: string; os_guess?: string; status: string; open_ports: { port: number; protocol: string; service: string; version: string }[]; risk_score: number };
export type DastJob = { id: number; name: string; target_url: string; status: string; findings_count: number; critical_count: number; high_count: number; created_at: string; finished_at?: string };
export type DastFindingT = { id: number; template_id?: string; name: string; severity: string; matched_url?: string; description?: string; remediation?: string; cvss?: number; cve?: string; status: string; tags: string[] };
export type CspmRuleT = { id: number; rule_id: string; provider: string; service: string; title: string; severity: string; description?: string; remediation?: string; enabled: boolean };
export type CspmFindingT = { id: number; rule_id: string; provider: string; account_id?: string; region?: string; resource_id?: string; resource_type?: string; severity: string; title: string; description?: string; status: string; detected_at: string };
export type ContainerJob = { id: number; image: string; registry?: string; status: string; os_name?: string; findings_count: number; critical_count: number; high_count: number; triggered_by: string; created_at: string; finished_at?: string };
export type ContainerFindingT = { id: number; cve?: string; package_name: string; installed_version?: string; fixed_version?: string; severity: string; cvss?: number; title?: string; description?: string; layer?: string; status: string };
export type CertScan = { id: number; host: string; port: number; subject_cn?: string; issuer?: string; days_until_expiry?: number; tls_version?: string; grade?: string; is_expired: boolean; is_self_signed: boolean; has_weak_cipher: boolean; has_old_tls: boolean; issues: string[]; scanned_at: string };
// CrowdStrike types
export type YaraRuleT = { id: number; name: string; description?: string; rule_text: string; severity: string; enabled: boolean; compiled_ok: boolean; tags: string[]; created_by: string; created_at: string };
export type YaraMatchT = { id: number; rule_name: string; severity: string; asset_id?: number; fim_event_id?: number; file_path?: string; file_hash?: string; matched_strings: string[]; reviewed: boolean; reviewed_by?: string; matched_at: string };
export type AdEventT = { id: number; event_id: number; event_type: string; username?: string; domain?: string; source_ip?: string; workstation?: string; logon_type?: number; failure_reason?: string; target_object?: string; severity: string; risk_flag: boolean; created_at: string };
export type IdentityStatsT = { total_events: number; risk_events: number; failed_logons: number; lockouts: number; brute_force_suspects: { username: string; failed_count: number }[]; top_source_ips: { ip: string; count: number }[] };
export type DcPolicyT = { id: number; name: string; action: string; vendor_id?: string; product_id?: string; serial_number?: string; device_class?: string; description?: string; enabled: boolean; created_by: string; created_at: string };
export type UsbEventT = { id: number; asset_id?: number; event_action: string; vendor_id?: string; product_id?: string; vendor_name?: string; product_name?: string; serial_number?: string; device_class?: string; policy_action?: string; created_at: string };
export type ZtaScoreT = { id: number; asset_id: number; overall_score: number; patch_score: number; auth_score: number; integrity_score: number; agent_score: number; fim_score: number; usb_score: number; firewall_score: number; grade: string; details: Record<string, number>; computed_at: string };
export type FirewallRuleT = { id: number; name: string; direction: string; protocol: string; local_port?: string; remote_ip?: string; remote_port?: string; action: string; priority: number; enabled: boolean; platform: string; description?: string; created_by: string; created_at: string };
export type FwChangeT = { id: number; rule_id?: number; asset_id?: number; change_type: string; changed_by: string; diff?: Record<string, unknown>; created_at: string };
export type RansomwareT = { id: number; asset_id?: number; fim_event_id?: number; file_path?: string; file_hash?: string; entropy_score?: number; entropy_delta?: number; extension_changed: boolean; original_extension?: string; new_extension?: string; rapid_modification: boolean; indicator_type: string; confidence: string; status: string; reviewed_by?: string; created_at: string };
export type CsOverview = { yara_rules: number; yara_matches_24h: number; yara_unreviewed: number; identity_risk_events_24h: number; lockouts_24h: number; usb_blocked_24h: number; dc_policies: number; firewall_rules: number; ransomware_open: number; low_zta_assets: number; behavior_rules: number };
export type BcpPlan = { id: number; name: string; description?: string; plan_type: string; rto_hours?: number; rpo_hours?: number; status: string; owner?: string; last_tested?: string; next_review?: string; created_by: string; created_at: string };
export type BcpScenario = { id: number; plan_id: number; name: string; description?: string; likelihood: string; impact: string; recovery_steps?: string; responsible_team?: string };
export type VendorQuestionnaire = { id: number; vendor_id?: number; vendor_name?: string; title: string; status: string; score?: number; assignee_email?: string; questions: { id: number; question: string; category: string; answer?: string; score?: number; notes?: string }[]; created_by: string; created_at: string; submitted_at?: string };
export type ApmService = { id: number; name: string; language?: string; version?: string; environment?: string; last_seen?: string; traces_1h: number; errors_1h: number; error_rate: number; avg_latency_ms?: number };
export type ApmTrace = { id: number; service_id: number; trace_id: string; root_operation: string; http_method?: string; http_url?: string; http_status?: number; duration_ms: number; error: boolean; error_message?: string; span_count: number; started_at?: string };
export type LogPipeline = { id: number; name: string; description?: string; source_filter?: string; enabled: boolean; rules: { type: string; pattern: string; target_field?: string }[]; created_by: string; created_at: string };

// Phase 9 types
export type AssetTag = { id: number; asset_id: number; tag_name: string; tag_value?: string; color: string; created_by: string; created_at: string };
export type PolicyVersion = { id: number; policy_id: number; version_number: number; version_label: string; change_notes?: string; changed_by: string; created_at: string; content_length: number };
export type PolicyDiff = { v1: PolicyVersion; v2: PolicyVersion; diff: string; additions: number; deletions: number };
export type AgentCommand = { id: number; asset_id: number; command_type: string; parameters: Record<string, unknown>; status: string; created_at: string; acknowledged_at?: string; executed_at?: string };
export type ThreatGraphNode = { id: string; type: string; label: string; severity: string; ip?: string; environment?: string; criticality?: string; mitre?: string; tactic?: string; source?: string; created_at?: string };
export type ThreatGraphEdge = { source: string; target: string; label: string };
export type ThreatGraph = { nodes: ThreatGraphNode[]; edges: ThreatGraphEdge[]; hours: number; asset_count: number; alert_count: number; event_count: number; correlation_count: number };
export type ServiceMapNode = { id: string; name: string; language?: string; environment?: string; total_traces: number; error_rate: number; avg_latency_ms?: number };
export type ServiceMap = { nodes: ServiceMapNode[]; edges: { source: string; target: string; call_count: number }[]; hours: number };
