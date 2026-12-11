import asyncio
import csv
import io
import ipaddress
import os
import platform
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal
from pathlib import Path
from starlette.staticfiles import StaticFiles

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from . import diagnostics
from .engine import Engine, interfaces, utcnow
from .store import Store
from scapy.all import conf


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interface_id: str = "sample-replay"
    mode: Literal["live", "replay"] = "live"
    filter_preset: Literal["all", "tcp", "udp", "dns", "icmp"] = "all"
    max_duration_seconds: int = Field(default=600, ge=5, le=1800)
    store_packet_metadata: bool = False


class SettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    retention_days: int = Field(7, ge=1, le=90)
    max_capture_seconds: int = Field(600, ge=5, le=1800)
    packet_buffer_limit: int = Field(10000, ge=100, le=10000)
    traffic_threshold_bps: int = Field(10000000, ge=1, le=100000000000)
    packet_threshold_pps: int = Field(1000, ge=1, le=10000000)
    alert_duration_seconds: int = Field(10, ge=1, le=120)
    alert_cooldown_seconds: int = Field(60, ge=1, le=3600)
    local_subnet: str = "192.168.1.0/24"
    approved_targets: list[str] = Field(default=["127.0.0.1", "::1"], max_length=20)
    approved_dns_names: list[str] = Field(default=["example.com"], max_length=20)
    store_packet_metadata: bool = False

    @field_validator("local_subnet")
    @classmethod
    def subnet(cls, value):
        return str(ipaddress.ip_network(value, strict=False))

    @field_validator("approved_targets")
    @classmethod
    def addresses(cls, values):
        return list(dict.fromkeys(str(ipaddress.ip_address(v)) for v in values))

    @field_validator("approved_dns_names")
    @classmethod
    def names(cls, values):
        import re
        for v in values:
            if len(v) > 253 or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", v):
                raise ValueError("Use plain DNS names without URLs or wildcards.")
        return list(dict.fromkeys(v.lower() for v in values))


class PingRequest(BaseModel):
    target: str
    count: int = Field(4, ge=1, le=10)


class DNSRequest(BaseModel):
    name: str = Field(max_length=253)


def create_app(database_path=None):
    hosted = os.environ.get("TRAFFICLENS_HOSTED_DEMO") == "1"
    store = Store(":memory:" if hosted else database_path or os.environ.get("TRAFFICLENS_DB", "data/trafficlens.db"))
    engine = Engine(store)
    token = secrets.token_urlsafe(32)
    origins = {"http://127.0.0.1:3000", "http://localhost:3000"}
    hosts = {"127.0.0.1", "localhost", "testserver"}
    if hosted:
        public_host = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "cn-lab-proj-production.up.railway.app").strip().lower()
        hosts.add(public_host)
        hosts.add("healthcheck.railway.app")
        origins.add("https://" + public_host)
    diagnostic_gate = threading.Lock()
    last_diagnostic = [0.0]
    clients = set()

    def cleanup():
        before = datetime.now(timezone.utc) - timedelta(days=store.settings()["retention_days"])
        store.cleanup(before.isoformat())

    @asynccontextmanager
    async def lifespan(app):
        cleanup()
        async def upkeep():
            while True:
                await asyncio.sleep(3600)
                await run_in_threadpool(cleanup)
        task = asyncio.create_task(upkeep())
        yield
        task.cancel()
        await run_in_threadpool(engine.stop)
        store.close()

    app = FastAPI(title="TrafficLens API", version="0.1.0", lifespan=lifespan)
    app.state.engine = engine
    app.state.store = store
    app.add_middleware(CORSMiddleware, allow_origins=list(origins), allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-Session-Token"])

    @app.middleware("http")
    async def local_access(request: Request, call_next):
        origin = request.headers.get("origin")
        host = request.headers.get("host", "").split(":")[0]
        if host.lower() not in hosts or (origin and origin not in origins):
            return JSONResponse({"code": "forbidden_origin", "message": "This host or frontend origin is not allowed."}, status_code=403)
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if not secrets.compare_digest(request.headers.get("x-session-token", ""), token):
                return JSONResponse({"code": "invalid_token", "message": "Refresh the app to establish a local session."}, status_code=403)
            size = request.headers.get("content-length", "0")
            if not size.isdigit() or int(size) > 16384:
                return JSONResponse({"code": "request_too_large", "message": "Request exceeds 16 KiB."}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return JSONResponse({"code": "request_failed", "message": str(exc.detail)}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        details = [{"field": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"code": "validation_error", "message": "Check the supplied values.", "details": details}, status_code=422)

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "capabilities": {"live_capture": not hosted and (bool(conf.use_pcap) if platform.system() == "Windows" else True), "hosted_demo": hosted, "sample_replay": True, "pcap_upload": False}, "version": "0.1.0"}

    @app.get("/api/v1/auth/session")
    def session_token():
        return {"token": token}

    @app.get("/api/v1/interfaces")
    def list_interfaces():
        if hosted:
            return {"items": [], "error": None}
        try:
            return {"items": interfaces(), "error": None}
        except Exception:
            return {"items": [], "error": "Interfaces unavailable. Check the capture driver or use sample replay."}

    @app.get("/api/v1/capture/status")
    def status():
        return engine.status()

    @app.post("/api/v1/capture/start", status_code=202)
    def start(body: StartRequest):
        if hosted and body.mode != "replay":
            raise HTTPException(403, "Live capture is available only in the local app. Choose Sample replay.")
        if hosted:
            body.max_duration_seconds = min(body.max_duration_seconds, 60)
            body.store_packet_metadata = False
            for old in store.sessions()[19:]:
                if old["state"] not in ("starting", "running", "stopping"):
                    store.delete(old["id"])
        cleanup()
        try:
            return engine.start(**body.model_dump())
        except RuntimeError as exc:
            raise HTTPException(409, str(exc))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except OSError as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/v1/capture/stop")
    def stop():
        return engine.stop()

    @app.get("/api/v1/snapshot")
    def snapshot(session_id: str | None = None):
        if session_id and not store.session(session_id):
            raise HTTPException(404, "Session not found.")
        return engine.snapshot(session_id)

    @app.get("/api/v1/metrics/summary")
    def summary(session_id: str | None = None):
        return engine.snapshot(session_id)["summary"]

    @app.get("/api/v1/metrics/timeseries")
    def timeseries(session_id: str | None = None):
        return engine.snapshot(session_id)["timeseries"]

    def packet_source(sid):
        with engine.lock:
            if engine.session and sid == engine.session["id"]:
                return list(reversed(engine.recent))
        return store.packets(sid)

    @app.get("/api/v1/packets")
    def packets(session_id: str | None = None, protocol: str | None = None, src_ip: str | None = None,
                dst_ip: str | None = None, port: int | None = None, direction: str | None = None,
                limit: int = 50, cursor: int | None = None):
        if not 1 <= limit <= 200 or (port is not None and not 0 <= port <= 65535) or (cursor is not None and cursor < 1):
            raise HTTPException(422, "Invalid page size, port or cursor.")
        sid = session_id or engine.status()["session_id"]
        if not sid:
            return {"items": [], "next_cursor": None, "expired": False, "retention_enabled": False}
        session = store.session(sid)
        if not session:
            raise HTTPException(404, "Session not found.")
        items = packet_source(sid)
        expired = bool(items and cursor and cursor <= items[-1]["id"])
        matches = [p for p in items if (not cursor or p["id"] < cursor)
                   and (not protocol or p["protocol"] == protocol)
                   and (not src_ip or p["src_ip"] == src_ip) and (not dst_ip or p["dst_ip"] == dst_ip)
                   and (port is None or port in (p["src_port"], p["dst_port"]))
                   and (not direction or p["direction"] == direction)]
        page = matches[:limit]
        return {"items": page, "next_cursor": page[-1]["id"] if len(matches) > limit else None,
                "expired": expired, "retention_enabled": session["retention_enabled"]}

    @app.get("/api/v1/packets/{packet_id}")
    def packet_detail(packet_id: int, session_id: str):
        packet = next((p for p in packet_source(session_id) if p["id"] == packet_id), None)
        if not packet:
            raise HTTPException(404, "Packet not retained or expired from the recent buffer.")
        return packet

    @app.get("/api/v1/endpoints")
    def endpoints(session_id: str | None = None):
        return engine.snapshot(session_id)["endpoints"]

    @app.get("/api/v1/alerts")
    def alerts(session_id: str | None = None):
        return store.alerts(session_id)

    @app.patch("/api/v1/alerts/{alert_id}")
    def acknowledge(alert_id: str):
        alert = next((a for a in store.alerts() if a["id"] == alert_id), None)
        if not alert:
            raise HTTPException(404, "Alert not found.")
        alert["acknowledged_at"] = alert["acknowledged_at"] or utcnow()
        store.save_alert(alert)
        return alert

    def run_diagnostic(kind, target, count=4):
        if hosted:
            raise HTTPException(403, "Network diagnostics are available in the local app; this public deployment demonstrates sample traffic.")
        settings = store.settings()
        allowed = settings["approved_targets"] if kind == "ping" else settings["approved_dns_names"]
        if target not in allowed:
            raise HTTPException(403, "Target is not approved. Add an authorized target in Settings.")
        if not diagnostic_gate.acquire(blocking=False):
            raise HTTPException(429, "A diagnostic is already running.")
        try:
            if time.monotonic() - last_diagnostic[0] < 2:
                raise HTTPException(429, "Wait two seconds between diagnostics.")
            last_diagnostic[0] = time.monotonic()
            result = diagnostics.ping(target, count) if kind == "ping" else diagnostics.resolve(target)
            store.save_diagnostic(result)
            with engine.lock:
                if engine.session and engine.session["state"] == "running":
                    if kind == "ping" and count >= 10 and result["loss_percent"] >= 20:
                        engine.alert("probe_loss:" + target, "Probe nonresponse", "warning", {"target": target, "observed": result["loss_percent"], "threshold": 20, "explanation": result["explanation"]})
                    if kind == "ping":
                        rule = "high_latency:" + target
                        engine.streaks[rule] = engine.streaks[rule] + 1 if (result["mean_rtt_ms"] or 0) > 100 else 0
                        if engine.streaks[rule] >= 3:
                            engine.alert(rule, "High probe latency", "warning", {"target": target, "observed": result["mean_rtt_ms"], "threshold": 100, "duration_runs": 3})
            return result
        finally:
            diagnostic_gate.release()

    @app.post("/api/v1/diagnostics/ping")
    def ping(body: PingRequest):
        return run_diagnostic("ping", body.target, body.count)

    @app.post("/api/v1/diagnostics/dns")
    def dns(body: DNSRequest):
        return run_diagnostic("dns", body.name.lower())

    @app.get("/api/v1/sessions")
    def sessions():
        return [{k: v for k, v in s.items() if k != "endpoints"} for s in store.sessions()]

    @app.get("/api/v1/sessions/{sid}")
    def get_session(sid: str):
        s = store.session(sid)
        if not s:
            raise HTTPException(404, "Session not found.")
        return s

    @app.delete("/api/v1/sessions/{sid}")
    def delete_session(sid: str):
        with engine.lifecycle, engine.lock:
            if engine.session and sid == engine.session["id"]:
                if engine.session["state"] in ("starting", "running", "stopping"):
                    raise HTTPException(409, "Stop the capture before deleting this session.")
                engine.session = None
                engine.recent.clear()
            store.delete(sid)
        return {"deleted": True}

    @app.get("/api/v1/sessions/{sid}/export")
    def export(sid: str, mask: bool = True):
        s = store.session(sid)
        if not s:
            raise HTTPException(404, "Session not found.")
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["session_id", "mode", "start_at", "end_at", "total_packets", "total_bytes", "app_drops"])
        writer.writerow([s.get(k) for k in ("id", "mode", "start_at", "end_at", "total_packets", "total_bytes", "app_drops")])
        writer.writerow([])
        writer.writerow(["endpoint", "mac", "sent_bytes", "received_bytes", "packets", "last_seen"])
        for index, endpoint in enumerate(s["endpoints"].values()):
            def safe(value):
                text = str(value or "")
                return "'" + text if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else text
            writer.writerow([f"endpoint-{index + 1}" if mask else safe(endpoint["ip"]),
                             "hidden" if mask else safe(endpoint["mac"]), endpoint["sent_bytes"], endpoint["received_bytes"], endpoint["packets"], endpoint["last_seen"]])
        return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="trafficlens-{sid}.csv"'})

    @app.get("/api/v1/settings")
    def settings():
        return store.settings()

    @app.patch("/api/v1/settings")
    def save_settings(body: SettingsRequest):
        if hosted:
            raise HTTPException(403, "Settings are read-only in the shared public demo.")
        with engine.lifecycle:
            if engine.status()["state"] in ("starting", "running", "stopping"):
                raise HTTPException(409, "Stop the capture before changing settings.")
            store.save_settings(body.model_dump())
            cleanup()
        return store.settings()

    @app.websocket("/api/v1/ws/live")
    async def websocket(ws: WebSocket):
        if ws.headers.get("origin") not in origins or len(clients) >= 5:
            await ws.close(code=1008)
            return
        await ws.accept()
        try:
            auth = await asyncio.wait_for(ws.receive_json(), timeout=5)
            if not isinstance(auth, dict) or not secrets.compare_digest(str(auth.get("token", "")), token):
                await ws.close(code=1008)
                return
            clients.add(ws)
            while True:
                snap = await run_in_threadpool(engine.snapshot)
                await asyncio.wait_for(ws.send_json({"type": "snapshot", "sequence": engine.sequence,
                    "session_id": engine.status()["session_id"], "timestamp": utcnow(), "data": snap}), timeout=3)
                await asyncio.sleep(1)
        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError, ValueError):
            pass
        finally:
            clients.discard(ws)
            try:
                await ws.close()
            except RuntimeError:
                pass

    static_dir = os.environ.get("TRAFFICLENS_STATIC_DIR")
    if static_dir:
        app.mount("/", StaticFiles(directory=Path(static_dir), html=True), name="dashboard")
    return app


app = create_app()
