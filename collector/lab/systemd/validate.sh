#!/usr/bin/env bash
# Validates the collector's documented installation and systemd unit in a throwaway Ubuntu 24.04 container that runs
# a real systemd (PID 1), a real rsyslog writing /var/log/auth.log, and delivers to a real SOC-Lite stack.
# Nothing on the host's systemd is touched. Secrets are generated or read from files and never printed.
#
# Prerequisites: a SOC-Lite stack whose frontend joins a Docker network you name (for example the throwaway
# stack from scripts/soc-lab/stack.sh in the APORIA repository), a built collector wheel, and the lab image:
#   (cd collector && uv build --wheel --out-dir /tmp/wheel)
#   docker build -t soc-collector-systemd-lab collector/lab/systemd
#   LAB=/tmp/lab NETWORK=<project>_public SOC_URL=http://127.0.0.1:<port> WHEEL_DIR=/tmp/wheel \
#     IMAGE=soc-collector-systemd-lab collector/lab/systemd/validate.sh
#
# Environment: LAB (dir with admin.pw, written by stack.sh), NETWORK, SOC_URL (reachable from this host),
# SOC_HOST (name of the SOC-Lite frontend on NETWORK, default frontend), WHEEL_DIR, IMAGE, NAME (container).
set -uo pipefail
: "${LAB:?}" "${NETWORK:?}" "${SOC_URL:?}" "${WHEEL_DIR:?}" "${IMAGE:?}"
SOC_HOST=${SOC_HOST:-frontend}; NAME=${NAME:-collector-systemd-lab}
README="$(cd "$(dirname "$0")/../.." && pwd)/README.md"
pass=0; fail=0
ok()   { printf 'PASS  %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail+1)); }
chk()  { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
sh_c() { docker exec "$NAME" bash -c "$1"; }
api()  { curl -s -m 20 -H 'content-type: application/json' "$@"; }
jget() { python3 -c "import sys,json; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }

docker rm -f "$NAME" >/dev/null 2>&1
docker run -d --name "$NAME" --network "$NETWORK" --cgroupns=private --security-opt writable-cgroups=true \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v "$WHEEL_DIR:/wheel:ro" "$IMAGE" >/dev/null || { echo "cannot start $NAME"; exit 2; }
trap 'docker rm -f "$NAME" >/dev/null 2>&1' EXIT
for _ in $(seq 1 30); do [ "$(sh_c 'systemctl is-system-running' 2>/dev/null)" = running ] && break; sleep 1; done
chk "systemd is PID 1 and the system is running" "[ \"\$(docker exec $NAME cat /proc/1/comm)\" = systemd ] && [ \"\$(docker exec $NAME systemctl is-system-running)\" = running ]"
chk "rsyslog is active and /var/log/auth.log exists" "docker exec $NAME bash -c 'systemctl is-active rsyslog && logger -p auth.info -t probe hello && sleep 1 && test -f /var/log/auth.log'"

# --- SOC-Lite side: a source and a key for the collector (admin credentials stay in files and variables)
TOKEN=$(api -X POST "$SOC_URL/api/v1/auth/login" -d "{\"username\":\"labadmin\",\"password\":\"$(tr -d '\n' < "$LAB/admin.pw")\"}" | jget "d['access_token']")
SRC=$(api -X POST "$SOC_URL/api/v1/sources" -H "authorization: Bearer $TOKEN" \
  -d '{"name":"collector-systemd-lab","kind":"agent","allowed_apps":["sshd","sudo","su","pam","nginx"]}' | jget "d['id']")
mkkey() { api -X POST "$SOC_URL/api/v1/sources/$SRC/keys" -H "authorization: Bearer $TOKEN" -d "{\"name\":\"$1\"}"; }
K1=$(mkkey lab-1); KEY1=$(printf '%s' "$K1" | jget "d['api_key']"); KEYID1=$(printf '%s' "$K1" | jget "d['id']")
chk "source and first key created" "[ -n \"$SRC\" ] && [ -n \"$KEY1\" ]"

# --- installation, exactly as an operator would (service user, state dir, key file, config, unit from the README)
IP=$(sh_c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1")
sh_c "python3 -m venv /opt/soc-collector && /opt/soc-collector/bin/pip install --quiet --no-index /wheel/*.whl && ln -s /opt/soc-collector/bin/soc-collector /usr/local/bin/soc-collector"
chk "collector installed from the wheel; soc-collector --help runs" "docker exec $NAME soc-collector --help"
sh_c "useradd --system --no-create-home --shell /usr/sbin/nologin soc-collector && usermod -aG adm soc-collector && install -d -m 0700 -o soc-collector -g soc-collector /var/lib/soc-collector && install -d -m 0750 -o root -g soc-collector /etc/soc-collector"
printf '%s\n' "$KEY1" | docker exec -i "$NAME" bash -c 'cat > /etc/soc-collector/api.key && chown soc-collector:soc-collector /etc/soc-collector/api.key && chmod 600 /etc/soc-collector/api.key'
docker exec -i "$NAME" bash -c 'cat > /etc/soc-collector/config.toml && chown root:soc-collector /etc/soc-collector/config.toml && chmod 640 /etc/soc-collector/config.toml' <<TOML
[server]
url = "http://$SOC_HOST:8080"
allow_insecure_http = true
[collector]
state_dir = "/var/lib/soc-collector"
host_ip = "$IP"
[options]
flush_interval_seconds = 1.0
[retry]
max_attempts = 3
base_delay_seconds = 1
max_delay_seconds = 2
[[sources]]
path = "/var/log/auth.log"
timestamp_timezone = "UTC"
TOML
# the unit is taken verbatim from the README so the documented artefact is what gets tested
awk '/^```ini/{f=1;next} /^```/{f=0} f' "$README" | docker exec -i "$NAME" bash -c 'cat > /etc/systemd/system/soc-collector.service'
chk "unit file extracted from the README is not empty" "docker exec $NAME test -s /etc/systemd/system/soc-collector.service"
chk "systemd-analyze verify accepts the unit" "docker exec $NAME systemd-analyze verify /etc/systemd/system/soc-collector.service"
chk "check-config --check-sources succeeds as the service user" \
  "docker exec $NAME runuser -u soc-collector -- env SOC_COLLECTOR_API_KEY_FILE=/etc/soc-collector/api.key soc-collector check-config --config /etc/soc-collector/config.toml --check-sources"
chk "service user can read auth.log (adm) but not write it" \
  "docker exec $NAME runuser -u soc-collector -- bash -c 'test -r /var/log/auth.log && ! test -w /var/log/auth.log'"
sh_c "systemctl daemon-reload && systemctl enable --now soc-collector" >/dev/null 2>&1
sleep 3
chk "service starts and is active" "[ \"\$(docker exec $NAME systemctl is-active soc-collector)\" = active ]"
chk "service is enabled for boot" "[ \"\$(docker exec $NAME systemctl is-enabled soc-collector)\" = enabled ]"
chk "service runs as the unprivileged user" "[ \"\$(docker exec $NAME ps -o user= -p \$(docker exec $NAME systemctl show -p MainPID --value soc-collector))\" = soc-collect+ ] || docker exec $NAME bash -c 'ps -o user:20= -p \$(systemctl show -p MainPID --value soc-collector) | grep -q soc-collector'"

# --- events: real sudo/PAM activity plus synthetic sshd lines written by logger (clearly marked as synthetic by the address 203.0.113.0/24)
sh_c "useradd -m demo && echo 'demo:not-a-real-password' | chpasswd"
for i in 1 2 3; do sh_c "logger -p auth.info -t sshd \"Failed password for invalid user mallory from 203.0.113.50 port 4$i ssh2\""; done
sh_c "echo wrong | su -s /bin/bash demo -c 'sudo -S -k true' >/dev/null 2>&1; true"
EVENTS=""
for _ in $(seq 1 30); do
  EVENTS=$(api "$SOC_URL/api/v1/events?limit=100&from=2020-01-01T00:00:00Z" -H "authorization: Bearer $TOKEN")
  n=$(printf '%s' "$EVENTS" | jget "sum(1 for e in d['items'] if e['source_app']=='sshd' and e['source_ip']=='203.0.113.50')"); [ "${n:-0}" -ge 3 ] && break; sleep 1
done
chk "3 sshd events from the synthetic address reached SOC-Lite" "[ \"${n:-0}\" -ge 3 ]"
chk "a sudo or PAM event from real local activity reached SOC-Lite" \
  "printf '%s' '$EVENTS' | python3 -c \"import sys,json; d=json.load(sys.stdin); sys.exit(0 if any(e['source_app'] in ('sudo','su','pam') for e in d['items']) else 1)\""
chk "no password or key text appears in the stored events" "! printf '%s' '$EVENTS' | grep -q -e 'not-a-real-password' -e \"$KEY1\""
chk "collector status reports healthy" "docker exec $NAME runuser -u soc-collector -- soc-collector status --config /etc/soc-collector/config.toml"

# --- restart after failure
PID0=$(sh_c "systemctl show -p MainPID --value soc-collector")
sh_c "kill -9 $PID0"; sleep 4
PID1=$(sh_c "systemctl show -p MainPID --value soc-collector")
chk "service restarts after SIGKILL (new main PID, active)" "[ \"$PID1\" != \"$PID0\" ] && [ \"\$(docker exec $NAME systemctl is-active soc-collector)\" = active ]"
chk "NRestarts is 1" "[ \"\$(docker exec $NAME systemctl show -p NRestarts --value soc-collector)\" = 1 ]"
sh_c "logger -p auth.info -t sshd 'Failed password for invalid user trudy from 203.0.113.51 port 4999 ssh2'"
for _ in $(seq 1 20); do m=$(api "$SOC_URL/api/v1/events?limit=100&from=2020-01-01T00:00:00Z" -H "authorization: Bearer $TOKEN" | jget "sum(1 for e in d['items'] if e['source_ip']=='203.0.113.51')"); [ "${m:-0}" -ge 1 ] && break; sleep 1; done
chk "a line written after the restart is delivered" "[ \"${m:-0}\" -ge 1 ]"
T=$(api "$SOC_URL/api/v1/events?limit=100&from=2020-01-01T00:00:00Z" -H "authorization: Bearer $TOKEN" | jget "sum(1 for e in d['items'] if e['source_ip']=='203.0.113.50')")
chk "the restart did not re-send earlier lines (still 3 events from 203.0.113.50)" "[ \"${T:-0}\" -eq 3 ]"

# --- permanent delivery halt (exit 5) must not be restarted blindly
api -X DELETE "$SOC_URL/api/v1/api-keys/$KEYID1" -H "authorization: Bearer $TOKEN" >/dev/null
sh_c "logger -p auth.info -t sshd 'Failed password for invalid user eve from 203.0.113.52 port 4000 ssh2'"
for _ in $(seq 1 40); do st=$(sh_c "systemctl is-active soc-collector"); [ "$st" = failed ] && break; sleep 1; done
chk "after the key is revoked the service ends in failed state (not restarting)" "[ \"$st\" = failed ]"
chk "exit status was 5 and systemd did not restart it" "docker exec $NAME bash -c 'systemctl show -p ExecMainStatus --value soc-collector | grep -qx 5 && [ \$(systemctl show -p NRestarts --value soc-collector) -le 1 ]'"
K2=$(mkkey lab-2); KEY2=$(printf '%s' "$K2" | jget "d['api_key']")
printf '%s\n' "$KEY2" | docker exec -i "$NAME" bash -c 'cat > /etc/soc-collector/api.key'
sh_c "systemctl reset-failed soc-collector; systemctl start soc-collector"
for _ in $(seq 1 30); do k=$(api "$SOC_URL/api/v1/events?limit=100&from=2020-01-01T00:00:00Z" -H "authorization: Bearer $TOKEN" | jget "sum(1 for e in d['items'] if e['source_ip']=='203.0.113.52')"); [ "${k:-0}" -ge 1 ] && break; sleep 1; done
chk "with a new key the collector resumes and the held line is delivered" "[ \"${k:-0}\" -ge 1 ]"

# --- clean shutdown
START=$(date +%s)
sh_c "systemctl stop soc-collector"
chk "systemctl stop finishes within 15 s" "[ $(( $(date +%s) - START )) -le 15 ]"
chk "journal records a clean stop (exit status 0, no failure)" \
  "docker exec $NAME bash -c 'journalctl -u soc-collector --no-pager -n 20 | grep -qE \"Deactivated successfully|Stopped\" && ! systemctl is-failed --quiet soc-collector'"
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
