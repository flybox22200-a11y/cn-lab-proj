import ipaddress
import platform
import re
import subprocess
import time

import dns.resolver

from .engine import utcnow


def ping(target: str, count: int):
    target = str(ipaddress.ip_address(target))
    samples = []
    for _ in range(count):
        if platform.system() == "Windows":
            command = ["ping", "-n", "1", "-w", "1000", target]
        else:
            command = ["ping", "-n", "-c", "1", "-W", "1", target]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=3,
                                    shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            # ICMP unreachable responses can also return exit 0 on Windows.
            match = re.search(r"(?:time|temps|zeit)\s*[=<]\s*([\d.,]+)\s*ms", result.stdout, re.I)
            ok = result.returncode == 0 and match is not None
            samples.append(float(match[1].replace(",", ".")) if ok else None)
        except (subprocess.TimeoutExpired, OSError):
            samples.append(None)
    replies = [s for s in samples if s is not None]
    return {"type": "ping", "target": target, "created_at": utcnow(),
            "status": "success" if len(replies) == count else "partial" if replies else "failed",
            "sent": count, "received": len(replies), "loss_percent": (count - len(replies)) / count * 100,
            "mean_rtt_ms": round(sum(replies) / len(replies), 2) if replies else None,
            "samples": samples, "explanation": "Nonresponse may indicate filtering or rate limits. Probe results do not measure passive network packet loss. RTT parsing supports English, French and German ping output."}


def resolve(name: str):
    start = time.monotonic()
    try:
        answer = dns.resolver.resolve(name, "A", lifetime=3)
        return {"type": "dns", "target": name, "status": "success", "created_at": utcnow(),
                "answers": [str(item) for item in answer], "duration_ms": round((time.monotonic() - start) * 1000, 2),
                "explanation": "A-record query through the host's configured DNS resolver."}
    except dns.exception.DNSException:
        return {"type": "dns", "target": name, "status": "failed", "created_at": utcnow(),
                "answers": [], "duration_ms": round((time.monotonic() - start) * 1000, 2),
                "explanation": "DNS resolution failed or exceeded the three-second timeout."}
