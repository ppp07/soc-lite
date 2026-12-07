# Day 12: collector lab report (Stage 7)

What the Linux authentication collector (`collector/`, ADR-0014) did against **real** sshd, sudo,
su, PAM and rsyslog in disposable Docker containers, delivering to the **real** SOC-Lite backend
code and MongoDB over **verified TLS**, with every claim checked by reading the events back through
the real API. Numbers below come from runs of `collector/tests/lab`; where a fact is only known
from an earlier run it says so.

Nothing here was run against the user's own SOC-Lite stack. The lab has its own network, backend
image, MongoDB (tmpfs, no volume), TLS proxy and two or three target hosts, all labeled
`com.soc-lite.lab=collector-day12`, all named `soccollab-*`, and removed at the end of every run.
(The Day 13 runs use `collector-day13`. The Day 19 demonstration reuses this lab under the label `day19`, keeps
it running between commands and publishes one frontend on 127.0.0.1: see
[day19-demonstration-guide.md](day19-demonstration-guide.md).)
The session fixture snapshots every non-lab container, network and volume first and fails the run
if any differs afterwards (this is itself a test).

## How to run

```bash
cd collector
uv run pytest -m lab tests/lab -v          # builds 4 images on first use; about 14 minutes
```

Lab tests are skipped without `-m lab`. They need Docker and refuse to start if any
`soccollab-*` resource already exists. Prerequisite for the unit/process/contract suites: see
`collector/README.md`.

## Results

| Area | Evidence | Result |
|---|---|---|
| 7.0 Isolation | Every lab container labeled, unprivileged, no published port, `cap_drop ALL`; lab network separate from the main stack; backend reachable only inside it, and through TLS | passed |
| 7.1 Ubuntu 24.04 | Real `auth.log`, ssh password/key/invalid-user/burst, sudo ok/failed, su, PAM; every log line accounted for; events equal the real activity; `raw` is the exact real line; alerts raised by the real detection rules | passed |
| 7.2 Rocky Linux 9 | `/var/log/secure`, legacy timestamps in a configured zone, `sshd-session`, root-only log read by a non-root user through a named ACL, real logrotate, faillock | passed (see "Flake" below) |
| 7.3 Rotation | rename+create, rename with unread tail, copytruncate (caught up and with unread tail), rapid successive rotations, rotation while the collector is down, deleted and compressed rotations | passed: exactly the numbered lines written, none missing, none stored twice; the two unrecoverable cases are reported as a gap, never hidden |
| 7.4 Failure and recovery | backend paused, backend stopped, MongoDB cut, collector network cut, SIGTERM and SIGKILL during an outage, real HTTP 429, a source that does not allow sshd | passed: nothing lost, nothing stored twice, checkpoint never moved past an unconfirmed line |
| 7.5 TLS | verified chain and name delivers; untrusted CA, wrong name, expired certificate and TLS to a plain port each halt with exit 5 (`halt_reason=tls`), deliver nothing, and never retry over HTTP; plain `http://` to a non-loopback host is a configuration error | passed |
| 7.5 IPv6 | a genuine IPv6 SSH session over the lab's ULA network (`fd00:` addresses) is logged by real sshd and reaches the backend with the canonical IPv6 `source_ip`, filterable through the real API | passed |
| 7.5 Older OpenSSH | Rocky Linux 8 (OpenSSH 8.0p1): classic `sshd` process name, same scenario and accounting | passed |
| 7.6 Capabilities | each capability removed in turn from a probe doing real work | see below |

### HTTP 429

The backend's real ingest limiter answered 429 with `Retry-After`. The collector waited the full
`Retry-After` (60 s), then resumed; 700 events sent in 10 batches with one 429, none lost, none
duplicated. The 429 is what a large backlog does: the backend's `ingest_rate_limit_per_minute`
(default 600 events per API key) is a real limit, and the collector copes with it by design.

### IPv6: what is real and what is synthetic

- **Real:** an end-to-end IPv6 login (`ssh -6`) from the attacker container to the target, logged
  by real sshd, delivered and stored. This is the only genuine IPv6 coverage.
- **Never observed:** real sshd **never writes an IPv4-mapped address** (`::ffff:a.b.c.d`). It logs
  the plain IPv4 form (observed: `172.20.0.5`). The collector's handling of mapped addresses is
  therefore covered only by synthetic unit fixtures, and the lab proves that the real input does
  not occur. It is not evidence the synthetic path matches any real line.
- Link-local, zone-id (`fe80::1%eth0`) and scoped addresses were not generated and are covered by
  unit fixtures only.

### Linux capabilities (non-root, no privileged containers)

Every container starts with `cap_drop: ALL`. For each candidate capability, a probe container
without that one capability was asked to do the real work (sshd password login, sudo, su, rsyslog
writes and survives a HUP, and the log is read by the unprivileged collector user through its
group). If the work failed, the capability is required. Empirical minimum:

| Container | Required (and granted) |
|---|---|
| Ubuntu 24.04 target | `CHOWN`, `FOWNER`, `SETUID`, `SETGID`, `SYS_CHROOT`, `KILL` |
| Rocky Linux 9 target | `CHOWN`, `FOWNER`, `SETUID`, `SETGID`, `SYS_CHROOT`, `DAC_OVERRIDE`, `AUDIT_WRITE` |
| MongoDB | `CHOWN`, `SETUID`, `SETGID` |
| Backend, attacker, TLS proxy | none |

Findings:

- **`KILL` on Ubuntu** only because logrotate's HUP (sent as root) must reach rsyslogd, which runs
  as the `syslog` user. Without it: `kill: Operation not permitted`.
- **`DAC_OVERRIDE` and `AUDIT_WRITE` on Rocky:** removing either one makes the probe fail there
  and not on Ubuntu. The experiment shows they are required; it did not isolate which exact
  operation needs them (not investigated further).
- **`DAC_OVERRIDE` is also granted to the Ubuntu lab target, but only for the test harness**
  (it runs helper commands as root inside user-owned home directories and reads the
  `syslog:adm 0640` log). It is declared separately (`HARNESS_ONLY_CAPS`) and a test pins it.
  sshd, sudo, su, rsyslog and the collector do not need it.
- **The collector itself needs no capability.** It runs as an unprivileged user, reads the log
  through group `adm` (Debian) or a named ACL (RHEL), and writes only its own 0700 state
  directory.
- An earlier version of the probe read the log as root, which made `DAC_OVERRIDE` and
  `DAC_READ_SEARCH` look interchangeable, and so each looked individually removable. The probe now
  reads as the collector user. `NET_BIND_SERVICE`, `DAC_READ_SEARCH` and (on Ubuntu)
  `AUDIT_WRITE` were granted before and are not needed.
- Caveat: "required" means required for the scenarios the probe runs. A different PAM stack, or
  `sshd` with `UsePAM` features not exercised here, might need more.

## Failures found and how each was resolved

All lab failures were investigated individually. **No collector defect was found.**

1. **TLS control test failed in full runs only (lab defect).** It starts a collector with
   `from_start = true` on a log that earlier modules had grown to about 890 lines. The backend's
   real rate limit stopped the collector after 600 events with a 60 s `Retry-After`, longer than the
   test's 45 s wait. The collector behaved correctly (honoured `Retry-After`, six batches
   accepted and six checkpoint commits, nothing dropped). The test now starts from an empty log.
   `assert_exactly` also reports the collector's state, counters and log tail on failure.
2. **Three capability tests failed (lab over-grant).** The lab granted 5 to 6 more capabilities than
   needed. Resolved by deriving the minimum empirically, as above.
3. **Rocky `test_real_rhel_events_match_the_real_activity` failed once in one full run:** one
   `sudo_command success` event was missing from the tally. It passed in isolation (10 of 10)
   and in the other runs. **Cause not established.** `run_activity` now asserts that each real
   action had its expected outcome before the collector is judged, so a generator failure is named
   as such; see the final-run line below for whether it recurred.

## Known gaps (real behaviour, found by the lab, documented and not hidden)

- **su on RHEL is invisible.** util-linux `su` writes only PAM lines (no `(to X) Y on tty`, no
  `FAILED SU`). The collector reads su from the Debian-style lines and suppresses the PAM failure
  as their duplicate, so a real su success and a real su failure produce **no event** on Rocky.
  A test pins this.
- **An aborted sudo prompt leaves no event.** A real sudo interrupted after one wrong password
  logs only a `pam_unix(sudo:auth)` failure line. The collector suppresses that line because it
  expects sudo's "N incorrect password attempts" summary, which never arrives. The failure is in
  the log but not in SOC-Lite. A test pins this. Closing it needs a timed hold of the suppressed
  line (emit it if no summary follows), which changes the dedup design; deliberately not done in
  Day 12 and recommended as a follow-up.
- **OpenSSH 9.8+ penalties throttle a burst.** sshd drops connections itself, so the collector
  reports only what sshd logged. The standard scenario turns penalties off, as a documented lab
  accommodation.
- **copytruncate loses lines** written between logrotate's copy and truncate. No reader can see
  them (ADR-0014).
- Not tested: journald (not supported), systemd service behaviour (no systemd in the lab),
  non-glibc distributions, real network partitions between hosts (a container network cut was
  tested), clock steps, very large (multi-GB) logs, NFS state directories (unsupported).

## Final run

One full lab run after the last change: **56 passed, 0 failed, 12 min 47 s** (53 tests existed at the
start of Stage 7; three were added to pin the capability grants). The Rocky `sudo_command` miss
did not recur in this run or in an isolated Rocky run, so its cause is **still unexplained**. It is
recorded as an unresolved intermittent lab observation, not as fixed.

Other suites at the same point (collector environment unless stated):

| Suite | Result |
|---|---|
| Unit and process tests | 982 passed, line coverage 96% (2722 statements, 108 missed) |
| Contract tests, real backend code and MongoDB, `SOC_CONTRACT_REQUIRED=1` | 32 passed |
| ruff check, ruff format --check, mypy --strict | clean (84 files formatted, 81 type-checked) |

Not run: the backend and frontend suites (neither was changed), and the new CI job itself (it
cannot run until the branch is pushed; its steps were run locally, including strict contract mode,
and the workflow file parses).
