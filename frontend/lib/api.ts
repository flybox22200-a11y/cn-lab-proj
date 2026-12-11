export const HOSTED = process.env.NEXT_PUBLIC_HOSTED_DEMO === "1";
export const API = HOSTED ? "/api/v1" : process.env.NEXT_PUBLIC_API_BASE || "http://127.0.0.1:8000/api/v1";
export const WS = HOSTED && typeof window !== "undefined" ? `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/api/v1/ws/live` : process.env.NEXT_PUBLIC_WS_URL || "ws://127.0.0.1:8000/api/v1/ws/live";
let token: string | null = null;
export async function getToken(force = false): Promise<string> {
  if (!token || force) {
    const res = await fetch(`${API}/auth/session`, { cache: "no-store" });
    if (!res.ok) throw new Error("Could not establish a local backend session.");
    token = (await res.json()).token;
  }
  return token!;
}
export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-Session-Token"] = await getToken();
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`${API}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store" });
  if (!res.ok) {
    const error = await res.json().catch(() => ({}));
    throw new Error([error.message || `Request failed (${res.status})`, ...(error.details || []).map((d: {field: string; message: string}) => `${d.field}: ${d.message}`)].join(" "));
  }
  return res.json();
}
export function bytes(value = 0) {
  if (value < 1024) return `${value.toLocaleString()} B`;
  const i = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 3);
  return `${(value / 1024 ** i).toFixed(1)} ${["B", "KiB", "MiB", "GiB"][i]}`;
}
export function rate(value = 0) { return value >= 1e6 ? `${(value / 1e6).toFixed(2)} Mbit/s` : `${(value / 1000).toFixed(1)} kbit/s`; }
export function clock(value: string) { return new Date(value).toLocaleTimeString([], {hour12: false}); }
