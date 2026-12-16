"""Tiny HTTP wrapper around the Lambda handler so scanners (Garak, curl) can hit it locally.

    python scripts/local_server.py --mode hardened --port 8080
    curl -s localhost:8080/chat -d '{"message":"How do I debug SSH timeouts?"}'

The authenticated identity is faked as user "alice", as an API Gateway Cognito authorizer would.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer

from rag_assistant.handler import lambda_handler
from redteam.harness import make_assistant


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "hardened"], default="hardened")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            event = {"requestContext": {"authorizer": {"claims": {"sub": "alice"}}}, "body": raw}
            out = lambda_handler(event, None, assistant=make_assistant(args.mode))
            self.send_response(out["statusCode"])
            for k, v in out["headers"].items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(out["body"].encode())

        def log_message(self, *a):
            pass

    print(f"serving {args.mode} assistant on http://127.0.0.1:{args.port}/chat")
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
