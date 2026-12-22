"""Serve the development SPA on loopback with a separate local Flask API."""

import argparse
import json
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"


class DevHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        if urlsplit(self.path).path != "/src/config.js":
            return super().do_GET()
        config = (FRONTEND / "src/config.js").read_text()
        body = (f"window.__UVT_API_BASE__ = {json.dumps(self.server.api_url)};\n" + config).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def frontend_server(port=5173, api_port=5000):
    server = ThreadingHTTPServer(("127.0.0.1", port), partial(DevHandler, directory=str(FRONTEND)))
    server.api_url = f"http://127.0.0.1:{api_port}"
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=5173)
    parser.add_argument("--api-port", type=int, default=5000)
    args = parser.parse_args()
    with frontend_server(args.port, args.api_port) as server:
        print(f"UVT at http://127.0.0.1:{server.server_port} using {server.api_url}", flush=True)
        server.serve_forever()
