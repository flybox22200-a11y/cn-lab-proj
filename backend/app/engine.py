import ipaddress
import queue
import copy
import socket
import threading
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timedelta, timezone

import psutil
from scapy.all import ARP, DNS, DNSQR, Ether, ICMP, IP, IPv6, TCP, UDP, AsyncSniffer, conf

from .parser import normalize


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def interfaces():
    stats = psutil.net_if_stats()
    addresses = psutil.net_if_addrs()
    result = []
    # Scapy's identifiers (including Windows GUIDs) are what AsyncSniffer accepts.
    for iface in conf.ifaces.values():
        name = iface.name
        entries = addresses.get(name, [])
        ips = [a.address.split("%")[0] for a in entries if a.family in (socket.AF_INET, socket.AF_INET6)]
        for value in (getattr(iface, "ips", {}) or {}).values():
            for addr in value:
                if addr and addr not in ips:
                    ips.append(addr.split("%")[0])
        status = stats.get(name)
        result.append({"id": str(iface.network_name), "name": name,
                       "description": getattr(iface, "description", name),
                       "addresses": ips, "is_up": status.isup if status else None})
    return result


FILTERS = {"all": "", "tcp": "tcp", "udp": "udp", "dns": "port 53", "icmp": "icmp or icmp6"}


class Engine:
    def __init__(self, store):
        self.store = store
        self.lock = threading.RLock()
        self.lifecycle = threading.Lock()
        self.events = queue.Queue(maxsize=5000)
        self.recent = deque(maxlen=10000)
        self.session = None
        self.sniffer = None
        self.worker = None
        self.stop_event = threading.Event()
        self.sequence = 0
        self.streaks = Counter()
        self.cooldowns = {}
        self.local_ips = set()
        self.bucket = None
        self.pending_packets = []
        self.last_error = None

    def start(self, interface_id, mode="live", filter_preset="all", max_duration_seconds=600, store_packet_metadata=False):
        with self.lifecycle:
            return self._start(interface_id, mode, filter_preset, max_duration_seconds, store_packet_metadata)

    def _start(self, interface_id, mode, filter_preset, max_duration_seconds, store_packet_metadata):
        with self.lock:
            if self.session and self.session["state"] in ("starting", "running", "stopping"):
                raise RuntimeError("A capture is already active.")
            if self.worker and self.worker.is_alive():
                raise RuntimeError("The previous capture is still shutting down.")
            settings = self.store.settings()
            self.local_subnet = ipaddress.ip_network(settings["local_subnet"], strict=False)
            if mode == "live":
                iface = next((i for i in interfaces() if i["id"] == interface_id), None)
                if not iface:
                    raise ValueError("Select an interface returned by the interface list.")
                self.local_ips = set(iface["addresses"])
            else:
                interface_id = "sample-replay"
                self.local_ips = {"192.168.1.10", "fd00::10"}
            if filter_preset not in FILTERS:
                raise ValueError("Unsupported capture filter.")
            self.recent = deque(maxlen=settings["packet_buffer_limit"])
            self.events = queue.Queue(maxsize=5000)
            self.pending_packets = []
            self.bucket = None
            self.streaks.clear()
            self.cooldowns.clear()
            self.stop_event.clear()
            self.sniffer = None
            self.last_error = None
            self.session = {
                "id": str(uuid.uuid4()), "mode": mode, "interface_id": interface_id,
                "state": "starting", "start_at": utcnow(), "end_at": None,
                "total_packets": 0, "total_bytes": 0, "app_drops": 0, "parse_errors": 0,
                "protocol_counts": {}, "endpoints": {}, "error": None,
                "max_duration_seconds": min(max_duration_seconds, settings["max_capture_seconds"]),
                "retention_enabled": store_packet_metadata, "filter_preset": filter_preset,
                "driver_drops": None,
            }
            self.store.save_session(self.session)
        try:
            if mode == "live":
                ready = threading.Event()
                self.sniffer = AsyncSniffer(iface=interface_id, store=False, prn=self._receive,
                                           filter=FILTERS[filter_preset] or None, promisc=False,
                                           started_callback=ready.set)
                self.sniffer.start()
                deadline = time.monotonic() + 4
                while not ready.wait(0.05):
                    if getattr(self.sniffer, "exception", None):
                        raise self.sniffer.exception
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Capture driver did not become ready.")
            with self.lock:
                self.session["state"] = "running"
                self.store.save_session(self.session)
            self.worker = threading.Thread(target=self._run, daemon=True, name="trafficlens-capture")
            self.worker.start()
        except Exception:
            self.stop_event.set()
            if self.sniffer and self.sniffer.running:
                try:
                    self.sniffer.stop(join=False)
                except Exception:
                    pass
            with self.lock:
                self.session.update(state="error", end_at=utcnow(),
                                    error="Capture unavailable. On Windows, check Npcap and capture permissions, then refresh interfaces. Sample replay is available.")
                self.last_error = self.session["error"]
                self.store.save_session(self.session)
            raise OSError(self.last_error)
        return self.status()

    def _receive(self, packet):
        try:
            event = normalize(packet, self.session["id"], 0, self.local_ips)
            self.events.put_nowait(event)
        except queue.Full:
            with self.lock:
                self.session["app_drops"] += 1
        except Exception:
            with self.lock:
                self.session["parse_errors"] += 1

    def _samples(self, second):
        """A finite synthetic fixture, never represented as observed live traffic."""
        packets = []
        for n in range(12 + (second % 12) * 4):
            source = "192.168.1.10"
            remote = ["192.0.2.20", "198.51.100.8", "203.0.113.12"][n % 3]
            outbound = n % 3 != 0
            ip = IP(src=source if outbound else remote, dst=remote if outbound else source)
            kind = n % 8
            if kind == 0:
                p = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/ARP(psrc=source, pdst="192.168.1.1", hwsrc="02:00:00:00:00:10", hwdst="00:00:00:00:00:00")
            elif kind == 1:
                p = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/ip/UDP(sport=53000, dport=53)/DNS(qd=DNSQR(qname="example.com"))
            elif kind == 2:
                p = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/ip/ICMP()
            elif kind == 3:
                p = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/IPv6(src="fd00::10", dst="2001:db8::20")/TCP(sport=51234, dport=443, flags="A")
            else:
                p = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")/ip/TCP(sport=51000 if outbound else 443, dport=443 if outbound else 51000, flags="PA")/(b"x" * (240 + n * 8))
            p.time = self.replay_epoch + second + n / 1000
            preset = self.session["filter_preset"]
            matches = preset == "all" or (preset == "tcp" and TCP in p) or (preset == "udp" and UDP in p) or (preset == "dns" and DNS in p) or (preset == "icmp" and ICMP in p)
            if matches:
                packets.append(p)
        return packets

    def _run(self):
        started = time.monotonic()
        last_tick = started
        replay_second = 0
        self.replay_epoch = int(time.time())
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                if now - started >= self.session["max_duration_seconds"]:
                    break
                if self.session["mode"] == "replay" and now - started >= replay_second:
                    if replay_second >= 60:
                        break
                    for packet in self._samples(replay_second):
                        self._receive(packet)
                    replay_second += 1
                if self.sniffer and (getattr(self.sniffer, "exception", None) or not self.sniffer.running):
                    raise RuntimeError("Capture worker ended unexpectedly. Check the adapter and driver.")
                try:
                    event = self.events.get(timeout=0.05)
                    with self.lock:
                        self.consume(event)
                except queue.Empty:
                    pass
                if now - last_tick >= 1:
                    with self.lock:
                        if self.session["mode"] == "live":
                            self.advance(int(time.time()))
                        self.store.save_session(self.session)
                        self.sequence += 1
                    last_tick = now
        except Exception as exc:
            with self.lock:
                self.session.update(state="error", error="Capture processing failed. Stop and check the local backend log.")
                self.alert("capture_failure", "Capture interrupted", "error", {"explanation": str(exc)[:200]})
        finally:
            if self.sniffer and self.sniffer.running:
                try:
                    self.sniffer.stop()
                except Exception:
                    with self.lock:
                        self.session.update(state="error", error="Capture driver could not stop cleanly. Restart the backend.")
            with self.lock:
                while not self.events.empty():
                    self.consume(self.events.get_nowait())
                self.flush()
                self.session.update(end_at=utcnow())
                if self.session["state"] != "error":
                    self.session["state"] = "stopped"
                self.store.save_session(self.session)
                self.sequence += 1

    def advance(self, second):
        if self.bucket is None:
            self.bucket = self._bucket(second)
        while self.bucket["epoch"] < second:
            prior = self.bucket["epoch"]
            self.flush()
            self.bucket = self._bucket(prior + 1)

    def _bucket(self, second):
        return {"epoch": second, "timestamp": datetime.fromtimestamp(second, timezone.utc).isoformat(),
                "packets": 0, "inbound_bytes": 0, "outbound_bytes": 0, "other_bytes": 0,
                "protocol_counts": {}, "duration_ms": 1000}

    def consume(self, event):
        second = int(datetime.fromisoformat(event["timestamp"]).timestamp())
        self.advance(second)
        s = self.session
        s["total_packets"] += 1
        s["total_bytes"] += event["length_bytes"]
        event["id"] = s["total_packets"]
        self.recent.append(event)
        if s["retention_enabled"] and s["total_packets"] <= 100000:
            self.pending_packets.append(event)
        elif s["retention_enabled"]:
            s["metadata_limit_reached"] = True
        proto = event["protocol"]
        s["protocol_counts"][proto] = s["protocol_counts"].get(proto, 0) + 1
        b = self.bucket
        b["packets"] += 1
        b[event["direction"] + "_bytes"] += event["length_bytes"]
        b["protocol_counts"][proto] = b["protocol_counts"].get(proto, 0) + 1
        for side, opposite, counter in (("src", "dst", "sent_bytes"), ("dst", "src", "received_bytes")):
            ip = event[side + "_ip"]
            if not ip:
                continue
            if ip not in s["endpoints"]:
                if len(s["endpoints"]) >= 10000:
                    s["endpoint_limit_reached"] = True
                    continue
                is_local = ipaddress.ip_address(ip) in self.local_subnet
                s["endpoints"][ip] = {"ip": ip, "mac": None, "sent_bytes": 0, "received_bytes": 0,
                                      "packets": 0, "first_seen": event["timestamp"], "last_seen": event["timestamp"], "is_local": is_local}
                if is_local:
                    self.alert("new_endpoint:" + ip, "New local endpoint", "info", {"target": ip, "explanation": "First observed this session; this does not identify a physical device."})
            ep = s["endpoints"][ip]
            ep[counter] += event["length_bytes"]
            ep["packets"] += 1
            ep["last_seen"] = max(ep["last_seen"], event["timestamp"])
            if event[side + "_mac"]:
                ep["mac"] = event[side + "_mac"]

    def flush(self):
        if not self.bucket:
            return
        b = self.bucket
        settings = self.store.settings()
        traffic = sum(b[d + "_bytes"] for d in ("inbound", "outbound", "other")) * 8
        for rule, title, observed, threshold in (
            ("high_traffic", "High observed traffic", traffic, settings["traffic_threshold_bps"]),
            ("high_packet_rate", "High packet rate", b["packets"], settings["packet_threshold_pps"]),
        ):
            self.streaks[rule] = self.streaks[rule] + 1 if observed > threshold else 0
            if self.streaks[rule] >= settings["alert_duration_seconds"]:
                self.alert(rule, title, "warning", {"observed": observed, "threshold": threshold,
                           "duration_seconds": self.streaks[rule], "explanation": "Sustained activity above the configured threshold; not proof of malicious traffic."})
        if self.session["app_drops"] > self.streaks["last_drops"]:
            self.alert("capture_overload", "Capture queue overload", "warning", {"observed": self.session["app_drops"], "explanation": "Metadata was dropped; observed totals are incomplete."})
        self.streaks["last_drops"] = self.session["app_drops"]
        self.store.save_session(self.session, b, self.pending_packets)
        self.pending_packets = []
        self.bucket = None

    def alert(self, rule, title, severity, evidence):
        now = time.monotonic()
        if now - self.cooldowns.get(rule, -1e9) < self.store.settings()["alert_cooldown_seconds"]:
            return
        self.cooldowns[rule] = now
        self.store.save_alert({"id": str(uuid.uuid4()), "session_id": self.session["id"] if self.session else None,
                               "rule": rule, "title": title, "severity": severity, "evidence": evidence,
                               "created_at": utcnow(), "acknowledged_at": None})

    def stop(self):
        with self.lifecycle:
            with self.lock:
                if not self.session or self.session["state"] not in ("starting", "running", "stopping"):
                    return self.status()
                self.session["state"] = "stopping"
                self.stop_event.set()
            if self.worker:
                self.worker.join(timeout=6)
            return self.status()

    def status(self):
        with self.lock:
            if not self.session:
                return {"state": "idle", "session_id": None, "mode": None}
            return {k: self.session.get(k) for k in ("state", "mode", "interface_id", "start_at", "end_at", "error", "app_drops", "parse_errors", "driver_drops")} | {"session_id": self.session["id"]}

    def snapshot(self, sid=None):
        with self.lock:
            s = self.session if self.session and (not sid or sid == self.session["id"]) else self.store.session(sid) if sid else None
            if not s:
                return {"session": None, "summary": {}, "timeseries": [], "endpoints": [], "alerts": [], "packets": []}
            buckets = self.store.buckets(s["id"])[-120:]
            if s is self.session and self.bucket:
                buckets.append(dict(self.bucket))
            endpoints = sorted(s["endpoints"].values(), key=lambda e: e["sent_bytes"] + e["received_bytes"], reverse=True)
            latest = buckets[-1] if buckets else {}
            ref = datetime.fromisoformat(latest["timestamp"]) if latest else datetime.now(timezone.utc)
            active = sum(datetime.fromisoformat(e["last_seen"]) >= ref - timedelta(minutes=5) for e in endpoints)
            summary = {"total_packets": s["total_packets"], "total_bytes": s["total_bytes"],
                       "packets_per_second": latest.get("packets", 0),
                       "traffic_bps": sum(latest.get(d + "_bytes", 0) for d in ("inbound", "outbound", "other")) * 8,
                       "active_endpoints": active, "protocol_counts": s["protocol_counts"], "app_drops": s["app_drops"]}
            packets = list(reversed(self.recent)) if s is self.session else self.store.packets(s["id"])
            return copy.deepcopy({"session": {k: v for k, v in s.items() if k != "endpoints"}, "summary": summary,
                    "timeseries": buckets, "endpoints": endpoints, "alerts": self.store.alerts(s["id"])[:100], "packets": packets[:50]})

