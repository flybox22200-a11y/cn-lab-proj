# Architecture and API

TrafficLens runs as two local services: Next.js on port 3000 and FastAPI on port 8000. A single backend process owns the active capture. No browser or hosted service accesses the network interface directly.

```mermaid
flowchart LR
  A[Scapy live sniffer or synthetic replay] --> B[Header parser]
  B --> C[Bounded queue: 5000 events]
  C --> D[One aggregation worker]
  D --> E[Recent packet buffer]
  D --> F[One-second buckets and alerts]
  F --> G[(SQLite)]
  E --> H[REST and WebSocket]
  G --> H
  H --> I[Next.js dashboard]
```

`backend/app/parser.py` normalizes protocol layers and direction. `engine.py` owns lifecycle, replay, aggregation and rule evaluation. `store.py` coordinates SQLite access with a lock and transactions. `diagnostics.py` uses fixed subprocess arguments and bounded resolver calls. `main.py` provides validated routes and local-origin/token protection.

The frontend gets a startup token through `/api/v1/auth/session`. Mutations send `X-Session-Token`; WebSockets send the token in their first message. The socket sends a bounded-by-capture-limits snapshot every second, with a session ID and sequence. Reconnection fetches REST state before resubscribing. This MVP uses full snapshots, not lossless event delivery.

## Routes

All paths below use `/api/v1`. FastAPI's `/docs` supplies the interactive request/response schema.

| Method | Path | Function |
|---|---|---|
| GET | `/health`, `/interfaces`, `/capture/status` | Capabilities, interface list, lifecycle |
| POST | `/capture/start`, `/capture/stop` | One capture; duplicate start returns 409; stop is idempotent |
| GET | `/snapshot` | Dashboard snapshot; optional `session_id` |
| GET | `/metrics/summary`, `/metrics/timeseries` | Summary or recent 120 buckets |
| GET | `/packets` | Session, protocol, source/destination IP, port, direction, limit and cursor filters |
| GET | `/packets/{id}` | Packet detail; `session_id` required |
| GET | `/endpoints`, `/alerts` | Session-scoped summaries and alert evidence |
| PATCH | `/alerts/{id}` | Acknowledge |
| POST | `/diagnostics/ping`, `/diagnostics/dns` | Allowlisted targets, bounded execution |
| GET | `/sessions`, `/sessions/{id}` | History |
| GET | `/sessions/{id}/export` | Summary and endpoint CSV; `mask=true` by default |
| DELETE | `/sessions/{id}` | Delete a stopped session and related records |
| GET/PATCH | `/settings` | Read or replace validated settings while capture is stopped |
| WS | `/ws/live` | Authenticated snapshots, up to five connected clients |

SQLite uses WAL and foreign keys. Session summaries contain endpoint aggregates; separate tables retain metric buckets, optional packet metadata, alerts, diagnostics and settings. Interrupted sessions become errors when the backend restarts. Retention runs on startup, hourly and when capture/settings change.

The first release deliberately uses SQLite's standard library driver and a single worker, without database migrations or a remote capture agent. The schema is initialized automatically. Future schema changes should introduce migrations before production data is upgraded.
