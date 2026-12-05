# Parser fixtures

`auth_iso.log`, `auth_legacy.log` and `auth_extra.log` are **authentic output** captured on
2026-12-03 from a disposable Ubuntu 24.04 container (OpenSSH 9.6, sudo, util-linux `su`, rsyslog)
that was attacked by two sibling containers on an isolated `internal` Docker network (no route to
the host or the internet). Throwaway users and per-run random credentials; nothing real.

Sanitization (the only edits; relationships between lines are preserved):

- The random container hostname was replaced by `lab-host`.
- The two Docker-internal client addresses were replaced by documentation-only addresses
  (RFC 5737 / RFC 3849), consistently across every line: client 1 `172.20.0.3` became
  `192.0.2.10` (IPv4, TEST-NET-1) and client 2 `172.20.0.4` became `2001:db8::4` (IPv6). This
  gives real IPv4 and IPv6 coverage in the authentic captures. Ports, pids and timestamps are
  unchanged.
- `203.0.113.9` inside one username is not a capture artefact: it is the address the attacker
  container *claimed* in a forged username. It is already a documentation address (TEST-NET-3)
  and is deliberately different from the real client.

- `auth_iso.log`: rsyslog default format (RFC 3339 timestamps with offset, server TZ Europe/Berlin).
- `auth_legacy.log`: the same scenario with rsyslog's traditional format
  (`Dec  3 19:39:34`, no year or zone, local time Europe/Berlin).
- `auth_extra.log`: successful `su`, `sudo` with a TTY, `3 incorrect password attempts`, and
  sshd's maximum-authentication-attempts lines.
- There is **no** synthetic fixture file. Cases the lab could not produce (OpenSSH 9.8
  `sshd-session`, IPv6, `Failed publickey`, RHEL-style `login` PAM with `rhost`, `sudo` with
  `TSID`, hostile and oversized lines) are written inline in
  `tests/unit/test_parsers_synthetic.py` and are marked as such there. Treat their behaviour as
  specification, not proof of what real hosts emit.
