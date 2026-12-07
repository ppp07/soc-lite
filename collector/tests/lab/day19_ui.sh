#!/usr/bin/env bash
# Run the Day 19 browser walkthrough against the live Day 19 lab (frontend on 127.0.0.1:19080).
#
#   collector/tests/lab/day19_ui.sh                 # screenshots -> docs/day19-evidence/screenshots
#
# Needs `playwright-cli` and a running lab (`python -m tests.lab.day19 up`, then `run`).
# Credentials come from the 0600 lab state file into a private temporary copy of day19_ui.js that is
# deleted on exit; they are never printed and never written next to the evidence.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
STATE="$HERE/.state/day19/state.json"
OUT="${DAY19_SHOTS:-$REPO/docs/day19-evidence/screenshots}"
[ -f "$STATE" ] || { echo "no lab state: run 'python -m tests.lab.day19 up' first" >&2; exit 2; }
command -v playwright-cli >/dev/null || { echo "playwright-cli is required" >&2; exit 2; }
curl -fsS -o /dev/null http://127.0.0.1:19080/health || { echo "the Day 19 frontend is not answering" >&2; exit 2; }
mkdir -p "$OUT"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/d19ui.XXXXXX")
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
python3 - "$STATE" "$HERE/day19_ui.js" "$WORK/run.js" "$OUT" <<'PY'
import json, os, sys
state, template, target, out = sys.argv[1:5]
users = json.load(open(state))["users"]
text = open(template).read()
text = text.replace("__PW_ANALYST__", users["demo-analyst"]["password"])
text = text.replace("__PW_APPROVER__", users["demo-approver"]["password"])
text = text.replace("__OUT_DIR__", out)
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
PY
cd "$WORK"
playwright-cli close >/dev/null 2>&1 || true
playwright-cli open http://127.0.0.1:19080/ >/dev/null 2>&1
# Only the result value is shown (never the script, which holds the passwords). Output is also
# redacted defensively: any occurrence of either demo password is replaced before it is printed.
set +e
playwright-cli --raw run-code --filename="$WORK/run.js" >"$WORK/out.txt" 2>&1
STATUS=$?
set -e
python3 - "$STATE" "$WORK/out.txt" <<'PY'
import json, sys
users = json.load(open(sys.argv[1]))["users"]
text = open(sys.argv[2]).read()
for name in ("demo-analyst", "demo-approver"):
    text = text.replace(users[name]["password"], "[redacted]")
print("\n".join(text.splitlines()[:60]))
PY
playwright-cli close >/dev/null 2>&1 || true
exit "$STATUS"
