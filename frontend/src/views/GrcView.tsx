import React from "react";
import { BarChart3, AlertTriangle, FileText, Shield, ClipboardCheck, Building2, ScrollText, UserCheck, GraduationCap, BookOpen, Bell, BarChartHorizontal, Workflow, Ambulance, ClipboardList, Plus, Trash2, ChevronUp, ChevronDown, ChevronRight, GitBranch, X, Play, RefreshCw, Send, Database, Users, CheckCircle2, MinusCircle, XCircle, Mail, TrendingDown, TrendingUp, Download } from "lucide-react";
import { API_BASE, useApi, apiFetch, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { GrcOverview, GrcRisk, GrcPolicy, GrcControl, GrcAudit, GrcAuditFinding, GrcFramework, GrcVendor, FrameworkStats, EvidenceFile, WorkflowTemplate, WorkflowInstance, BcpPlan, BcpScenario, VendorQuestionnaire, PolicyVersion, PolicyDiff } from "../lib/types";

// ── Phase 5: GRC View ─────────────────────────────────────────────────────────

export function GrcView({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function GrcOverviewTab({ token }: { token: string }) {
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

export function GrcRisksTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function GrcPoliciesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function GrcControlsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function GrcAuditsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function GrcAuditDetailPanel({ token, isAdmin, audit, onBack }: { token: string; isAdmin: boolean; audit: GrcAudit; onBack: () => void }) {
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

export function GrcVendorsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

// ── Evidence Panel (GRC controls) ─────────────────────────────────────────────

export function EvidencePanel({ token, controlRef, auditId }: { token: string; controlRef?: string; auditId?: number }) {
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

// ── Phase 8: GRC Workflows Tab ────────────────────────────────────────────────

export function WorkflowsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function BcpTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function QuestionnairesTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function PrivacyTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function TrainingTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function RegulatoryTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function ContractsTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function KriTab({ token, isAdmin }: { token: string; isAdmin: boolean }) {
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

export function ExecutiveTab({ token }: { token: string }) {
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

// ── Phase 9: Policy Versions Panel ───────────────────────────────────────────

export function PolicyVersionsPanel({ token, policyId, policyTitle }: { token: string; policyId: number; policyTitle: string }) {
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

export function EvidenceUpload({ token, controlRef, auditId, onUploaded }: { token: string; controlRef?: string; auditId?: number; onUploaded?: () => void }) {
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
