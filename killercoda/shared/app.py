# A tiny HTTP service for the scenarios: GET /api/order and /healthz.
# Behaviour comes from environment variables, so a "bad deploy" is just a new env value.
import os, random, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ERROR_RATE = float(os.environ.get("ERROR_RATE", "0"))
DELAY_MS = int(os.environ.get("DELAY_MS", "0"))
VERSION = os.environ.get("VERSION", "v1")
UPSTREAM = os.environ.get("UPSTREAM", "")  # e.g. http://inventory:8080


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, "ok")
        if self.path.startswith("/api/order"):
            if UPSTREAM:
                try:
                    urllib.request.urlopen(UPSTREAM + "/api/order", timeout=10).read()
                except Exception as e:  # noqa: BLE001 - the upstream failed: say so
                    return self.reply(502, f"upstream failed: {type(e).__name__}")
            if DELAY_MS:
                time.sleep(DELAY_MS / 1000)
            if random.random() < ERROR_RATE:
                return self.reply(500, f"error from {VERSION}")
            return self.reply(200, f"order ok from {VERSION}")
        return self.reply(404, "not found")

    def reply(self, code, text):
        body = (text + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
