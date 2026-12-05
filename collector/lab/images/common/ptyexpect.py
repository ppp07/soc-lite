#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and answer its prompts (lab use only, standard library).

Request (JSON on stdin, so secrets never appear on a command line):
  {"argv": ["ssh", ...], "script": [["password:", "secret\\n"], ...], "timeout": 30}
Each script step waits for its regex in the *new* output, then types the response. The reply is a
JSON object with the exit status, whether it timed out, and the last of the output with every
typed response masked.
"""

import json
import os
import pty
import re
import select
import sys
import time


def main() -> int:
    request = json.loads(sys.stdin.read())
    argv: list[str] = request["argv"]
    script: list[list[str]] = request.get("script", [])
    timeout = float(request.get("timeout", 30))
    secrets = [response.strip() for _, response in script if response.strip()]

    pid, master = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)  # noqa: S606
    output = b""
    consumed = 0
    step = 0
    deadline = time.monotonic() + timeout
    timed_out = False
    status = -1
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            os.kill(pid, 9)
            break
        ready, _, _ = select.select([master], [], [], min(remaining, 0.2))
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                break
            output += chunk
            while step < len(script):
                pattern, response = script[step]
                text = output[consumed:].decode(errors="replace")
                match = re.search(pattern, text)
                if not match:
                    break
                os.write(master, response.encode())
                consumed = len(output)
                step += 1
        else:
            done, state = os.waitpid(pid, os.WNOHANG)
            if done:
                status = state
                pid = 0
                break
    if pid:
        try:
            _, status = os.waitpid(pid, 0)
        except ChildProcessError:
            status = 0
    exit_code = os.waitstatus_to_exitcode(status) if status != -1 else -1
    text = output.decode(errors="replace")
    for secret in secrets:
        text = text.replace(secret, "***")
    print(
        json.dumps(
            {"exit": exit_code, "timed_out": timed_out, "steps_done": step, "tail": text[-1500:]}
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
