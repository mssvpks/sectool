import React from "react";
import { Plus, Trash2, ChevronUp, ChevronDown } from "lucide-react";
import { useApi, apiFetch, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";

type OrgSummary = { id: number; name: string; slug: string; user_count: number; created_at: string };
type OrgUser = { id: number; email: string; full_name: string; role: string; is_active: boolean; created_at: string };

export function MultiOrgView({ token }: { token: string }) {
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
