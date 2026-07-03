import React from "react";

export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export function useApi<T>(path: string, fallback: T, token: string, refresh = 0) {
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

export async function apiFetch(method: string, path: string, token: string, body?: unknown): Promise<unknown> {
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

export function severityClass(v: string) { return `pill ${v.toLowerCase().replace(/\s+/g, "-")}`; }
export function timeLabel(v: string) { return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(v)); }
export function fmtDate(v: string | undefined) { return v ? new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(v)) : "—"; }
export function scoreColor(s: string | undefined): string {
  if (!s) return "#64748b";
  const n = parseFloat(s);
  if (n >= 80) return "#16a34a";
  if (n >= 60) return "#d97706";
  return "#dc2626";
}
