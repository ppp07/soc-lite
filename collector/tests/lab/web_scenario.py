"""The traffic of the Day 13 nginx lab: an attacker, a benign client, and the odd requests between.

Every request is genuine and sent to a real nginx. ``plan_*`` only builds the list; sending and
the ledger are in ``labkit.webtraffic``. Counts are chosen to cross (or stay under) the rule
thresholds on purpose and are asserted by the tests, not assumed.
"""

import base64

from tests.lab.labkit.webtraffic import Traffic, http

TLS_HELLO = bytes.fromhex(
    "160301020001000"  # record header + handshake header start (deliberately truncated nonsense)
    "1fc0303" + "00" * 32 + "00"
)
SCANNERS = [
    "sqlmap/1.7.2#stable (https://sqlmap.org)",
    "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)",
    "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
    "Mozilla/5.0 zgrab/0.x",
    "gobuster/3.5",
    "WPScan v3.8.24 (https://wpscan.com/wordpress-security-scanner)",
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    "Fuzz Faster U Fool v2.0.0 ffuf/2.0.0",
]
TRAVERSAL = [
    "/../../etc/passwd",
    "/%2e%2e/%2e%2e/etc/passwd",
    "/a/..%2f..%2fetc/shadow",
    "/%252e%252e/%252e%252e/etc/hosts",
    "/static/..;/..;/etc/passwd",
]
SENSITIVE = ["/.env", "/.git/config", "/wp-config.php.bak", "/.aws/credentials", "/.ssh/id_rsa",
             "/etc/passwd", "/proc/self/environ", "/.htpasswd"]  # fmt: skip
PROBES = ["/phpmyadmin/index.php", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
          "/cgi-bin/test.cgi", "/actuator/env", "/manager/html"]  # fmt: skip
BENIGN_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
    "curl/8.5.0",
    "python-requests/2.31.0",
    "Go-http-client/1.1",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
]


def plan_normal(tr: Traffic) -> None:
    """Ordinary responses: nothing here should become an event under the default policy."""
    for target in ("/", "/ok", "/static/app.js", "/index.html"):
        tr.get("normal", target)
    tr.get("redirect", "/redir")
    tr.add("normal_post", http("POST", "/upload", body=b"hello"))


def plan_error_statuses(tr: Traffic) -> None:
    for i in range(3):
        tr.get("not_found", f"/missing-{i}.html")
    tr.get("forbidden_rule", "/forbidden/x")
    tr.get("forbidden_dir", "/dir/")
    tr.get("teapot", "/teapot")
    tr.add("method_not_allowed", http("POST", "/static/app.js", body=b"x"))
    tr.get("unauthorized_none", "/private/")
    auth = "Basic " + base64.b64encode(b"labuser:wrong-pw").decode()
    tr.get("unauthorized_mismatch", "/private/", headers={"Authorization": auth})
    auth = "Basic " + base64.b64encode(b"nosuchuser:pw").decode()
    tr.get("unauthorized_unknown_user", "/private/", headers={"Authorization": auth})
    tr.add("too_large", http("POST", "/upload", body=b"x" * 2048))
    for _ in range(3):  # 1r/m, burst 1: the third is limited (429)
        tr.get("limited", "/limited/")
    tr.get("upstream_timeout", "/slow")


def plan_server_errors(tr: Traffic, count: int) -> None:
    for i in range(count):
        tr.get("bad_gateway", f"/boom?n={i}")


def plan_attack(tr: Traffic) -> None:
    for path in TRAVERSAL:
        tr.get("traversal", path)
    for path in SENSITIVE:
        tr.get("sensitive", path)
    for path in PROBES:
        tr.get("probe", path)
    for agent in SCANNERS:
        tr.get("scanner_agent", "/", agent=agent)


def plan_scan(tr: Traffic, count: int, prefix: str = "/scan") -> None:
    for i in range(count):
        tr.get("scan_404", f"{prefix}/p{i}.php")


def plan_malformed(tr: Traffic) -> None:
    tr.add("garbage", b"\x00\x01\x02garbage\r\n\r\n")
    tr.add("tls_hello_to_http", TLS_HELLO)
    tr.add("unknown_method", http("BREW", "/pot"))
    tr.add("lowercase_method", http("get", "/ok"))
    tr.add("space_in_target", b"GET /a b HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
    tr.add("bad_version", http("GET", "/ok", version="HTTP/9.9"))
    tr.add("http09", b"GET /ok\r\n")
    tr.add("absolute_form", http("GET", ["http://evil.example/x?token=abcd1234", "HTTP/1.1"][0]))
    tr.add("connect", http("CONNECT", "example.com:443"))
    tr.add("double_space", b"GET  /ok HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
    tr.add(
        "control_byte_in_target",
        b"GET /a\x01b HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n",
    )
    tr.add(
        "raw_utf8_target",
        b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n",
    )
    tr.add(
        "quote_backslash_target",
        b'GET /q"x\\y HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n',
    )
    tr.add("quote_in_user_agent", http("GET", "/missing-ua", agent='a"b\\c\x01d'))
    tr.add("no_host_header", b"GET /ok HTTP/1.1\r\nConnection: close\r\n\r\n")
    tr.add("blank_request", b"\r\n\r\n")
    tr.add("empty_connection", b"")
    tr.add(
        "null_byte_target", b"GET /a\x00b HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n"
    )


def plan_secrets_and_forgery(tr: Traffic) -> None:
    opaque = "a1B2c3D4e5F6g7H8" * 3
    tr.get("secret_query", f"/cb-missing?access_token={opaque}&password=hunter2&ok=1")
    tr.get(
        "secret_referrer",
        "/missing-ref",
        headers={"Referer": "http://u:pw@r.example/p?token=abc&q=1"},
    )
    # A Basic-auth user name cannot contain ":" (the client/password separator), so a forged
    # timestamp with colons is impossible; brackets and spaces are not.
    forged = "x [01/Dec/2026 +0000] GET /admin 200 5 y"
    auth = "Basic " + base64.b64encode(f"{forged}:pw".encode()).decode()
    tr.get("forged_remote_user", "/private/forged", headers={"Authorization": auth})
    long_user = "u" * 300
    auth = "Basic " + base64.b64encode(f"{long_user}:pw".encode()).decode()
    tr.get("long_remote_user", "/private/long", headers={"Authorization": auth})
    tr.get("xff_spoof", "/missing-xff", headers={"X-Forwarded-For": "198.51.100.200"})
    # The request line imitates the error log's own trailer. nginx 1.24 refuses it (400); nginx
    # 1.20 serves it (404) and writes the text into the error message itself.
    tr.add(
        "forged_client_in_path",
        b"GET /f, client: 10.9.9.9, server: evil HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n",
    )


def plan_long(tr: Traffic) -> None:
    tr.get("uri_7k", "/" + "a" * 7000)
    tr.get("uri_9k", "/" + "b" * 9000)  # over the default 8 KiB buffer: 414
    tr.get("uri_20k", "/" + "c" * 20000, port=8082)  # logged at over 16 KiB: a counted failure


def plan_families(tr: Traffic) -> None:
    for i in range(2):
        tr.get("ipv6_native", f"/missing-v6-{i}", family="6")
    for i in range(2):  # an IPv4 client on the dual-stack socket: ::ffff:a.b.c.d
        tr.get("ipv4_mapped", f"/missing-m-{i}", port=8081)


def plan_baseline(tr: Traffic) -> None:
    """A plausible benign mix for a small site: mostly 200s, a few ordinary 404/401/403."""
    agents = BENIGN_AGENTS
    pages = ["/", "/ok", "/index.html", "/static/app.js", "/limited-free"]
    n = 0
    for _ in range(25):
        for page in pages[:4]:
            tr.get("baseline_ok", page, agent=agents[n % len(agents)])
            n += 1
    for _ in range(6):
        tr.get("baseline_redirect", "/redir", agent=agents[n % len(agents)])
        n += 1
    # ordinary broken links: the same few paths, repeated (8 distinct paths, 40 responses)
    broken = ["/favicon.ico", "/robots.txt", "/sitemap.xml", "/apple-touch-icon.png",
              "/static/app.js.map", "/wp-login.php", "/.well-known/acme-challenge/lab-token",
              "/docs/environment.html"]  # fmt: skip
    for i in range(40):
        tr.get("baseline_404", broken[i % len(broken)], agent=agents[n % len(agents)])
        n += 1
    # Strings that look like signatures but are not. Sent from the client's IPv6 address (a
    # separate source for the rules) so that their two 404s do not add to the IPv4 source's
    # distinct-path count: with them that source would sit exactly on the provisional threshold,
    # which is measured and reported separately.
    for path in ("/gitlab/projects", "/files/v1..v2.txt"):
        tr.get("baseline_lookalike", path, agent=agents[n % len(agents)], family="6")
        n += 1
    for _ in range(3):  # a user mistyping a password
        auth = "Basic " + base64.b64encode(b"labuser:typo").decode()
        tr.get("baseline_401", "/private/", headers={"Authorization": auth})
    tr.get("baseline_403", "/forbidden/doc")
