"""scripts/smoke-workflow.sh keeps its scratch files private and never uses fixed /tmp names."""

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "smoke-workflow.sh"
needs_tools = pytest.mark.skipif(
    any(shutil.which(tool) is None for tool in ("bash", "curl", "jq", "python3")),
    reason="needs bash, curl, jq and python3",
)


def test_script_uses_no_fixed_temp_file_names() -> None:
    text = SCRIPT.read_text()
    assert "/tmp/smoke" not in text  # noqa: S108 - asserting its absence
    assert "mktemp -d" in text
    assert "trap" in text


@needs_tools
def test_concurrent_runs_use_distinct_private_directories_and_clean_up(tmp_path: Path) -> None:
    both_running = threading.Barrier(2, timeout=20)
    seen_dirs: list[list[str]] = []

    class Stub(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            # Hold both scripts here: proves the two runs overlap in time.
            both_running.wait()
            seen_dirs.append(sorted(p.name for p in tmp_path.iterdir()))
            self._reply(200, {"status": "ok"})

        def do_POST(self) -> None:
            self._reply(401, {"detail": "no"})  # admin login fails: the script stops there

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "TMPDIR": str(tmp_path),
        "SMOKE_URL": f"http://127.0.0.1:{server.server_address[1]}",
        "SMOKE_ADMIN": "nobody",
        "SMOKE_PASSWORD": "nothing",
        "SMOKE_VERBOSE": "1",
    }
    try:
        procs = [
            subprocess.Popen(  # noqa: S603
                ["bash", str(SCRIPT)],  # noqa: S607
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(2)
        ]
        results = [p.communicate(timeout=60) for p in procs]
    finally:
        server.shutdown()
        server.server_close()

    workdirs = [
        line.split("workdir: ", 1)[1]
        for _out, err in results
        for line in err.splitlines()
        if line.startswith("workdir: ")
    ]
    assert len(workdirs) == 2
    assert workdirs[0] != workdirs[1]
    assert all(Path(w).parent == tmp_path for w in workdirs)
    # While both were running, each had its own private directory.
    assert any(len(names) == 2 for names in seen_dirs)
    assert all(p.returncode != 0 for p in procs)  # login against the stub fails, as intended
    # Both cleaned up after themselves, even though the runs failed.
    assert list(tmp_path.iterdir()) == []
