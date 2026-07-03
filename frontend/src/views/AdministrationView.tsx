import React from "react";
import { Database, Mail, BookKey, Users, Globe, KeyRound, Lock, ScrollText, ShieldCheck, Plus, Trash2, RefreshCw, CheckCheck, XCircle, CheckCircle2 } from "lucide-react";
import { useApi, apiFetch, fmtDate, API_BASE } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import { WebhooksPanel } from "./IncidentView";
import type { DbConfig, SmtpConfig, AdminUser, WebhookConfig, ApiKey, OidcConfig, AuditLogEntry } from "../lib/types";

export function AdministrationView({ token, isSuperadmin }: { token: string; isSuperadmin: boolean }) {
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

export function DatabasePanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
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

export function SmtpPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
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

export function LdapPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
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

export function UsersPanel({ token, showToast }: { token: string; showToast: (m: string, t?: "success" | "error" | "info") => void }) {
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

export function ApiKeysPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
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

export function OidcPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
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

export function AuditLogPanel({ token }: { token: string }) {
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

export function MfaSetupPanel({ token, showToast }: { token: string; showToast: (m: string, t: "success" | "error" | "info") => void }) {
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
