"""Genuine HTTP traffic for the nginx lab, with a ground-truth ledger.

Requests are raw bytes sent over a real socket, one connection each, strictly one after another,
so the order of nginx's log lines is the order they were sent. The client side runs INSIDE a lab
container (``CLIENT_PY``); nothing leaves the lab network. Every request is recorded with what the
client observed (the response status line), which is the ground truth the logs, the parsed
records and the backend events are reconciled against.
"""

import base64
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from tests.lab.labkit.env import Lab

CLIENT_PY = r"""
import base64, json, socket, sys
specs = json.load(sys.stdin)
out = []
for s in specs:
    status, got = None, b""
    try:
        if s["family"] == "unix":
            sock = socket.socket(socket.AF_UNIX); sock.settimeout(5); sock.connect(s["host"])
        else:
            fam = socket.AF_INET6 if s["family"] == "6" else socket.AF_INET
            sock = socket.socket(fam); sock.settimeout(5); sock.connect((s["host"], s["port"]))
        data = base64.b64decode(s["data"])
        if data:
            sock.sendall(data)
        if s.get("shutdown"):
            sock.shutdown(socket.SHUT_WR)
        sock.settimeout(s.get("wait", 5))
        while len(got) < 4096:
            chunk = sock.recv(4096)
            if not chunk:
                break
            got += chunk
            if b"\r\n" in got and not s.get("drain"):
                break
        sock.close()
    except OSError as exc:
        got = b"ERR " + type(exc).__name__.encode()
    line = got.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split(" ")
    if line.startswith("HTTP/") and len(parts) > 1 and parts[1].isdigit():
        status = int(parts[1])
    out.append({"id": s["id"], "status": status, "head": line[:80]})
json.dump(out, sys.stdout)
"""

UA = "Mozilla/5.0 (X11; Linux x86_64) LabBrowser/1.0"


def http(
    method: str,
    target: str,
    *,
    host: str = "lab.test",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
    agent: str | None = UA,
) -> bytes:
    """A well-formed request. ``target`` and the method are written exactly as given."""
    lines = [f"{method} {target} {version}".encode()]
    all_headers: dict[str, str] = {"Host": host, "Connection": "close"}
    if agent is not None:
        all_headers["User-Agent"] = agent
    if body:
        all_headers["Content-Length"] = str(len(body))
    all_headers.update(headers or {})
    lines += [f"{k}: {v}".encode() for k, v in all_headers.items()]
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


@dataclass
class Sent:
    """One request and what the client saw. ``label`` names the scenario, not the log content."""

    id: int
    label: str
    family: str  # "4" | "6" | "unix"
    port: int
    data: bytes
    source: str  # the client address nginx should log as $remote_addr (canonical)
    status: int | None = None
    head: str = ""
    marker: str = ""  # a unique token inside the request, when the request has room for one


@dataclass
class Traffic:
    client: str  # lab container the requests are sent from
    target_host: dict[str, str]  # family -> address of the nginx container
    sources: dict[str, str]  # family -> the client's own address
    sent: list[Sent] = field(default_factory=list)
    _next: int = 0

    def add(self, label: str, data: bytes, *, family: str = "4", port: int = 8080,
            marker: str = "") -> None:  # fmt: skip
        self.sent.append(
            Sent(self._next, label, family, port, data, self.sources.get(family, ""), marker=marker)
        )
        self._next += 1

    def get(self, label: str, target: str, **kw: Any) -> None:
        family = kw.pop("family", "4")
        port = kw.pop("port", 8080)
        self.add(label, http("GET", target, **kw), family=family, port=port, marker=target)

    def run(self, lab: Lab, *, start: int = 0) -> None:
        """Send everything from ``start`` on, in order; fill in what the client observed."""
        pending = self.sent[start:]
        specs = [
            {
                "id": s.id,
                "family": s.family,
                "host": self.target_host.get(s.family, ""),
                "port": s.port,
                "data": base64.b64encode(s.data).decode(),
                "wait": 4,
            }
            for s in pending
        ]
        for chunk_start in range(0, len(specs), 40):
            chunk = specs[chunk_start : chunk_start + 40]
            result = lab.exec(self.client, ["python3", "-c", CLIENT_PY], stdin=json.dumps(chunk), timeout=300)  # fmt: skip
            for reply in json.loads(result.stdout):
                sent = self.sent[reply["id"]]
                sent.status, sent.head = reply["status"], reply["head"]


def token() -> str:
    return secrets.token_hex(4)
