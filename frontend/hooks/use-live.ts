"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, getToken, WS } from "@/lib/api";
import { Snapshot } from "@/lib/types";
export const EMPTY: Snapshot = {session: null, summary: {}, timeseries: [], endpoints: [], alerts: [], packets: []};
export function useLive() {
  const [snapshot, setSnapshot] = useState<Snapshot>(EMPTY);
  const [connection, setConnection] = useState("connecting");
  const socket = useRef<WebSocket | null>(null);
  const refresh = useCallback(async () => { const data = await api<Snapshot>("/snapshot"); setSnapshot(data); }, []);
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    let failures = 0;
    async function connect() {
      try {
        const token = await getToken(true);
        const data = await api<Snapshot>("/snapshot");
        if (!active) return;
        setSnapshot(data);
        const ws = new WebSocket(WS);
        socket.current = ws;
        ws.onopen = () => { ws.send(JSON.stringify({token})); };
        ws.onmessage = (event) => {
          if (!active) return;
          try {
            const message = JSON.parse(event.data);
            if (message.type === "snapshot") { setSnapshot(message.data); setConnection("connected"); failures = 0; }
          } catch { setConnection("reconnecting"); }
        };
        ws.onerror = () => ws.close();
        ws.onclose = () => { if (active) { setConnection("reconnecting"); timer = setTimeout(connect, Math.min(1000 * 2 ** failures++, 10000)); } };
      } catch {
        if (active) { setConnection("offline"); timer = setTimeout(connect, Math.min(1000 * 2 ** failures++, 10000)); }
      }
    }
    connect();
    return () => { active = false; clearTimeout(timer); socket.current?.close(); };
  }, []);
  return { snapshot, connection, refresh };
}
