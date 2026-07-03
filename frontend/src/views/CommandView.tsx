import React from "react";
import { Boxes, Activity, AlertTriangle, Siren, ClipboardList, Database } from "lucide-react";
import { AreaChart, Area, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useApi } from "../lib/api";
import { MetricCard, AlertPanel } from "../lib/components";
import type { Overview, Telemetry, Alert, PostureScore } from "../lib/types";

export function CommandCenter({ token, overview, telemetry, alerts, chartData }: { token: string; overview: Overview; telemetry: Telemetry[]; alerts: Alert[]; chartData: { time: string; cpu: number; memory: number; disk: number }[] }) {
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
