#!/usr/bin/env python3
"""Minimal local HTTP echo server for W0-P03 credential mediation tests."""

import http.server
import json
import sys


class EchoHandler(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length", "0"))
        body_raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        payload = json.dumps(
            {
                "method": self.command,
                "host": self.headers.get("Host"),
                "path": self.path,
                "headers": dict(self.headers.items()),
                "body": body_raw,
            },
            sort_keys=True,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def log_message(self, format, *args):
        pass


def main():
    if len(sys.argv) != 2:
        print("usage: echo-server.py <port-file>", file=sys.stderr)
        sys.exit(2)
    port_file = sys.argv[1]
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), EchoHandler)
    with open(port_file, "w", encoding="utf-8") as fh:
        fh.write(str(srv.server_address[1]))
    srv.serve_forever()


if __name__ == "__main__":
    main()
