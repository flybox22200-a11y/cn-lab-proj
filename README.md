# TrafficLens

A local network traffic analysis app with a Next.js dashboard, FastAPI backend, Scapy packet decoding, WebSocket updates and SQLite history.

## Run on Windows

Use two terminals from this repository. Dependencies have been installed in this workspace.

You can also launch `start-backend.cmd` and `start-frontend.cmd` from the repository root. Keep both terminal windows open; Ctrl+C stops each service.

Backend:

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Frontend:

```powershell
cd frontend
npm.cmd run dev
```

Open **http://127.0.0.1:3000**. Choose **Sample replay**, then **Start capture** for a deterministic, synthetic 60-second demonstration. The sample uses the same parser, queue, aggregation and storage path as live traffic. No sample packets are transmitted.

For live capture on Windows, install [Npcap](https://npcap.com/#download) from its official distribution, restart the backend, select an authorized adapter and start capture. This machine reported no available libpcap provider during setup, so live capture is currently unverified. Capture-driver installation is a separate system change and was not performed automatically.

Run the backend with capture permissions only when needed. Keep both services bound to loopback. Use one backend worker; avoid auto-reload while capturing.

## Fresh installation

Requires Python 3.12 and Node.js 22 or compatible newer releases.

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-lock.txt
cd frontend
npm.cmd ci
```

The frontend uses localhost defaults; `frontend/.env.example` documents overrides. The backend stores data under `backend/data` when launched from `backend`. `TRAFFICLENS_DB` can override the SQLite path. The local session token is generated at startup and held only in browser memory.

## Implemented workflow

- Overview: traffic chart, exclusive protocol distribution, packet/byte totals, rolling endpoint count and recent alerts.
- Capture: real interface selection, capture presets, bounded start/stop, source/destination/protocol/port/direction filters, cursor pagination and decoded metadata details.
- Endpoints: search, local/external scope and sent/received statistics.
- Diagnostics: allowlisted ICMP and DNS checks, timeouts and concurrency limits. Add an authorized gateway IP in Settings to test it.
- Alerts: sustained traffic/packet thresholds, new local endpoints, queue overload, capture failure and diagnostic latency/nonresponse; cooldown and acknowledgment.
- Sessions: saved summary inspection, masked CSV export and deletion.
- Settings: retention, capture limits, thresholds, local subnet and diagnostic allowlists.

## Validation

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest tests -q
```

```powershell
cd frontend
npm.cmd run build
npm.cmd run typecheck
```

Browser smoke tests use installed Microsoft Edge and start their own services on ports 3000 and 8000. Stop existing services on those ports first:

```powershell
cd frontend
npx.cmd playwright test
```

## Limits and interpretation

Only traffic visible to the selected interface is observable. IP endpoints do not identify physical devices. Host-relative direction compares IP addresses to the capture interface; local/external endpoint labels use the configured subnet. Endpoint byte totals include both sides and must not be summed as link traffic.

Rates use one-second packet timestamp buckets, including replay. The newest bucket may still be filling. Capture lengths exclude some wire overhead. Driver/kernel drop counts are unavailable; application queue drops are tracked separately.

Recent packets are held in a bounded buffer. Persistent packet metadata is off by default and capped at 100,000 packets per session when enabled. Endpoint summaries are capped at 10,000 IPs per session. No packet payloads are persisted. Summaries default to seven-day retention; CSV exports mask IP/MAC addresses by default. DNS names in retained headers may be sensitive.

Ping RTT parsing supports English, French and German system output. Nonresponse may indicate filtering rather than packet loss. The app does not infer packet loss from passive capture.

Arbitrary PCAP upload, topology graphs, PDF reports, remote agents and multi-user accounts remain optional future work. The bundled replay is synthetic, not a recorded PCAP. Live capture throughput has not been benchmarked on this host.
