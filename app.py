#!/usr/bin/env python3
"""Neutral ops probe: verify egress through a caller-supplied HTTPS proxy.

Only allowlisted targets and only *.bringyour.com proxy hosts are accepted,
and every probe call needs the shared secret, so this is not an open proxy.
"""
import hmac
import json
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SECRET = os.environ.get("PROBE_SECRET", "")
PORT = int(os.environ.get("PORT", "8080"))
TARGETS = {
    "ipify": "https://api.ipify.org",
    "ippure": "https://my.ippure.com/v1/info",
    "speed": "https://speed.cloudflare.com/__down?bytes=5000000",
}
IP_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def valid_proxy(url):
    try:
        u = urlparse(url)
    except Exception:
        return False
    return (
        u.scheme == "https"
        and (u.hostname or "").endswith(".bringyour.com")
        and u.port == 7125
        and not u.username
        and not u.password
    )


def run_curl(proxy_url, target, timeout):
    cmd = ["curl", "-s", "-m", str(timeout)]
    if proxy_url:
        cmd += ["-x", proxy_url]
    if target == "speed":
        cmd += ["-o", "/dev/null", "-w", "%{speed_download} %{size_download}"]
    cmd.append(TARGETS[target])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 15)
    return r.stdout.strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/health"):
            self.send_json(200, {"ok": True, "service": "ops-probe"})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/probe":
            return self.send_json(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        if not SECRET or not hmac.compare_digest(auth, "Bearer " + SECRET):
            return self.send_json(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self.send_json(400, {"error": "bad json"})
        target = req.get("target", "ipify")
        if target not in TARGETS:
            return self.send_json(400, {"error": "target not allowlisted"})
        proxy_url = req.get("proxy_url") or None
        if proxy_url is not None and not valid_proxy(proxy_url):
            return self.send_json(400, {"error": "proxy not allowlisted"})
        n = max(1, min(int(req.get("n", 1)), 5))
        timeout = 60 if target == "speed" else 20
        results = []
        for _ in range(n):
            try:
                out = run_curl(proxy_url, target, timeout)
            except Exception as e:
                out = ""
                results.append({"error": type(e).__name__})
                continue
            if target == "ipify":
                m = IP_RE.fullmatch(out)
                results.append({"exit": out if m else None})
            elif target == "speed":
                parts = out.split()
                if len(parts) >= 2:
                    results.append({"mbps": round(float(parts[0]) * 8 / 1e6, 2),
                                    "bytes": int(float(parts[1]))})
                else:
                    results.append({"mbps": None, "bytes": 0})
            else:  # ippure: pass through JSON fields the caller already uses
                try:
                    d = json.loads(out)
                    results.append({"json": d if isinstance(d, dict) else {}})
                except Exception:
                    results.append({"json": {}, "raw": out[:200]})
        self.send_json(200, {"ok": True, "target": target, "results": results})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
