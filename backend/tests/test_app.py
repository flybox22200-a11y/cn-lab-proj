import time
import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, IPv6, TCP, UDP, DNS, DNSQR, ARP, ICMP, Raw
from app.main import create_app
from app.parser import normalize
from app.store import Store


@pytest.fixture
def client(tmp_path):
    app = create_app(str(tmp_path / "test.db"))
    with TestClient(app) as c:
        token = c.get("/api/v1/auth/session").json()["token"]
        c.headers["X-Session-Token"] = token
        yield c


def test_parser_layers_and_exclusive_categories():
    packets = [Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP(src="192.168.1.10",dst="192.0.2.1")/TCP(sport=123,dport=443),
               Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP()/UDP()/DNS(qd=DNSQR(qname="example.com")),
               Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/ARP(), Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP()/ICMP(), Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IPv6()/TCP(), Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/Raw(b"abc")]
    results = [normalize(p,"test",i,{"192.168.1.10"}) for i,p in enumerate(packets)]
    assert [r["protocol"] for r in results] == ["TCP","UDP","ARP","ICMP","TCP","Other"]
    assert results[0]["direction"] == "outbound"
    assert results[1]["dns_name"] == "example.com."
    assert results[4]["ip_version"] == 6
    assert results[-1]["src_ip"] is None
    assert all("payload" not in r for r in results)


def test_replay_lifecycle_filter_export_and_delete(client):
    start = client.post("/api/v1/capture/start",json={"mode":"replay","max_duration_seconds":5})
    assert start.status_code == 202, start.text
    sid = start.json()["session_id"]
    assert client.post("/api/v1/capture/start",json={"mode":"replay"}).status_code == 409
    deadline=time.monotonic()+3
    while client.get("/api/v1/metrics/summary").json().get("total_packets",0)<12 and time.monotonic()<deadline:
        time.sleep(.05)
    snap=client.get("/api/v1/snapshot").json()
    assert snap["summary"]["total_packets"] >= 12
    assert sum(snap["summary"]["protocol_counts"].values()) == snap["summary"]["total_packets"]
    assert sum(sum(b[k] for k in ("inbound_bytes","outbound_bytes","other_bytes")) for b in snap["timeseries"]) == snap["summary"]["total_bytes"]
    assert client.delete(f"/api/v1/sessions/{sid}").status_code == 409
    assert client.post("/api/v1/capture/stop").json()["state"] == "stopped"
    assert client.post("/api/v1/capture/stop").json()["state"] == "stopped"
    packets=client.get("/api/v1/packets?protocol=TCP&limit=2").json()
    assert len(packets["items"])==2
    assert all(p["protocol"]=="TCP" for p in packets["items"])
    cursor=packets["next_cursor"]
    assert all(p["id"]<cursor for p in client.get(f"/api/v1/packets?cursor={cursor}").json()["items"])
    csv=client.get(f"/api/v1/sessions/{sid}/export").text
    assert "endpoint-1" in csv and "192.168.1.10" not in csv
    assert client.delete(f"/api/v1/sessions/{sid}").status_code==200
    assert client.get(f"/api/v1/sessions/{sid}").status_code==404


def test_authorization_and_validation(client):
    assert client.post("/api/v1/capture/start",json={"mode":"replay"},headers={"X-Session-Token":"bad"}).status_code==403
    assert client.get("/api/v1/auth/session",headers={"Origin":"https://untrusted.example"}).status_code==403
    assert client.get("/api/v1/health",headers={"Host":"untrusted.example"}).status_code==403
    assert client.post("/api/v1/diagnostics/ping",json={"target":"192.0.2.1"}).status_code==403
    assert client.post("/api/v1/diagnostics/dns",json={"name":"unapproved.example"}).status_code==403
    assert client.get("/api/v1/packets?limit=201").status_code==422
    assert client.post("/api/v1/capture/start",json={"mode":"live","interface_id":"not-real"}).status_code==400
    assert client.patch("/api/v1/settings",json={"local_subnet":"bad"}).status_code==422


def test_websocket_authentication(client):
    with client.websocket_connect("/api/v1/ws/live",headers={"Origin":"http://127.0.0.1:3000"}) as ws:
        ws.send_json({"token":client.headers["X-Session-Token"]})
        msg=ws.receive_json()
        assert msg["type"]=="snapshot" and msg["data"]["session"] is None


def test_persistence_and_restart_recovery(tmp_path):
    path=str(tmp_path/"persist.db")
    store=Store(path)
    store.save_session({"id":"abc","start_at":"2026-01-01T00:00:00+00:00","state":"running","mode":"replay","interface_id":"sample"})
    store.close()
    reopened=Store(path)
    assert reopened.session("abc")["state"]=="error"
    reopened.delete("abc")
    assert reopened.session("abc") is None
    reopened.close()


def test_known_fixture_aggregation_and_cooldown(client):
    engine=client.app.state.engine
    store=client.app.state.store
    settings=store.settings()|{"traffic_threshold_bps":1,"alert_duration_seconds":1}
    store.save_settings(settings)
    # Stop the worker before feeding an exact, manually constructed sequence.
    engine.start("sample",mode="replay",max_duration_seconds=5)
    engine.stop()
    previous_alerts = len([a for a in store.alerts() if a["rule"] == "high_traffic"])
    with engine.lock:
        engine.session.update(total_packets=0,total_bytes=0,protocol_counts={},endpoints={})
        engine.bucket=None
        engine.recent.clear()
        engine.cooldowns.clear()
        packets=[Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP(src="192.168.1.10",dst="192.0.2.1")/TCP(),Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IP(src="192.0.2.1",dst="192.168.1.10")/UDP()]
        for i,p in enumerate(packets):
            p.time=1800000000+i
            engine.consume(normalize(p,engine.session["id"],0,{"192.168.1.10"}))
        engine.flush()
        assert engine.session["total_packets"]==2
        assert engine.session["total_bytes"]==54+42
        assert engine.session["endpoints"]["192.168.1.10"]["sent_bytes"]==54
        assert engine.session["endpoints"]["192.168.1.10"]["received_bytes"]==42
        assert len([a for a in store.alerts() if a["rule"]=="high_traffic"])==previous_alerts+1


def test_capture_driver_failure_is_actionable(client, monkeypatch):
    import app.engine as module
    monkeypatch.setattr(module, "interfaces", lambda: [{"id":"test", "addresses":[]}])
    def fail(**kwargs):
        raise OSError("unavailable")
    monkeypatch.setattr(module, "AsyncSniffer", fail)
    response = client.post("/api/v1/capture/start", json={"interface_id":"test"})
    assert response.status_code == 503
    assert "Npcap" in response.json()["message"]
    assert client.get("/api/v1/capture/status").json()["state"] == "error"


def test_queue_overflow_is_counted(client):
    import queue
    engine=client.app.state.engine
    engine.start("sample", mode="replay", max_duration_seconds=5)
    engine.stop()
    engine.events=queue.Queue(maxsize=1)
    packet=Ether(src="02:00:00:00:00:10",dst="02:00:00:00:00:20")/IP(src="192.168.1.10",dst="192.0.2.1")/TCP()
    engine._receive(packet)
    engine._receive(packet)
    assert engine.session["app_drops"]==1
    assert engine.events.qsize()==1


def test_retained_packets_and_settings(client):
    settings=client.get("/api/v1/settings").json()
    settings["store_packet_metadata"]=True
    assert client.patch("/api/v1/settings",json=settings).status_code==200
    sid=client.post("/api/v1/capture/start",json={"mode":"replay","store_packet_metadata":True}).json()["session_id"]
    assert client.patch("/api/v1/settings",json=settings).status_code==409
    deadline=time.monotonic()+2
    while client.get("/api/v1/metrics/summary").json().get("total_packets",0)<12 and time.monotonic()<deadline:
        time.sleep(.05)
    client.post("/api/v1/capture/stop")
    assert len(client.app.state.store.packets(sid))>=12


def test_hosted_dashboard_and_restrictions(monkeypatch, tmp_path):
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<html>TrafficLens dashboard</html>")
    monkeypatch.setenv("TRAFFICLENS_HOSTED_DEMO", "1")
    monkeypatch.setenv("TRAFFICLENS_STATIC_DIR", str(static))
    monkeypatch.setenv("RAILWAY_PUBLIC_DOMAIN", "cn-lab-proj-production.up.railway.app")
    with TestClient(create_app(), base_url="https://cn-lab-proj-production.up.railway.app") as c:
        assert "TrafficLens dashboard" in c.get("/").text
        assert c.get("/api/v1/health").json()["capabilities"]["live_capture"] is False
        c.headers["X-Session-Token"] = c.get("/api/v1/auth/session").json()["token"]
        c.headers["Origin"] = "https://cn-lab-proj-production.up.railway.app"
        assert c.post("/api/v1/capture/start",json={"mode":"live"}).status_code == 403
        assert c.post("/api/v1/diagnostics/ping",json={"target":"127.0.0.1"}).status_code == 403
        assert c.patch("/api/v1/settings",json={}).status_code == 403
        assert c.post("/api/v1/capture/start",json={"mode":"replay"}).status_code == 202
        assert c.post("/api/v1/capture/stop").status_code == 200
        assert c.get("/",headers={"Host":"untrusted.example"}).status_code == 403
        with c.websocket_connect("/api/v1/ws/live",headers={"Origin":"https://cn-lab-proj-production.up.railway.app"}) as ws:
            ws.send_json({"token":c.headers["X-Session-Token"]})
            assert ws.receive_json()["type"] == "snapshot"

