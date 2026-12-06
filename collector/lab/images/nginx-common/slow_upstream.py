"""A deliberately slow upstream for the lab: answers after 3 seconds (nginx times out at 1)."""

import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        time.sleep(3)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass


HTTPServer(("127.0.0.1", 9001), Handler).serve_forever()
