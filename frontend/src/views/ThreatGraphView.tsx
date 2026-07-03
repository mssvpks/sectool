import React from "react";
import { RefreshCw } from "lucide-react";
import { useApi } from "../lib/api";
import type { ThreatGraph } from "../lib/types";

const _NODE_COLORS: Record<string, string> = {
  asset: "#3b82f6", alert: "#ef4444", behavior: "#f97316",
  technique: "#a855f7", correlation: "#ec4899",
};

export function ThreatGraphView({ token }: { token: string }) {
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
