import React from "react";
import { Pencil, Trash2, ChevronUp, ChevronDown, Plus, RefreshCw, Tag, X, Terminal } from "lucide-react";
import { useApi, apiFetch, severityClass, fmtDate } from "../lib/api";
import { Toast, useToast } from "../lib/components";
import type { Asset, AssetTag, AgentCommand } from "../lib/types";

export function AssetPanel({ assets, token, isAdmin, onChange }: { assets: Asset[]; token: string; isAdmin: boolean; onChange: () => void }) {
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

export function AssetTagsPanel({ token, assetId }: { token: string; assetId: number }) {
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

export function AgentCommandsPanel({ token, assetId }: { token: string; assetId: number }) {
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
