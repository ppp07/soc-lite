"""An nginx lab host (Day 13): real logs on disk, the collector configured for web sources."""

from dataclasses import dataclass

from tests.lab.labkit.target import _LAUNCHER, CONFIG, KEY_FILE, STATE_DIR, TLS_URL, Target

ACCESS = "/var/log/nginx/lab-combined.log"
CUSTOM = "/var/log/nginx/lab-custom.log"
ERROR = "/var/log/nginx/error.log"
SOCKET = "/var/run/lab.sock"
# The ``log_format lab`` of lab.conf, as the collector is told it.
CUSTOM_TEMPLATE = (
    '$remote_addr - $remote_user [$time_iso8601] "$request" $status $body_bytes_sent '
    '"$http_referer" "$http_user_agent" $request_time "$host" "$upstream_response_time"'
)
# The access_log format each distribution's nginx package uses when a server sets none (:8083).
# Ubuntu's is nginx's built-in ``combined`` (the collector default); Rocky's ``main`` is below.
STOCK_TEMPLATE: dict[str, str | None] = {
    "ubuntu": None,
    "rocky": (
        '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
        '"$http_referer" "$http_user_agent" "$http_x_forwarded_for"'
    ),
}
NGINX_TZ = "Europe/Berlin"  # the zone nginx was started in (the error log has no zone)


@dataclass
class WebTarget(Target):
    def configure_web(
        self,
        api_key: str,
        *,
        emit: str = "errors",
        error_min_level: str = "warn",
        include_raw: bool = True,
        sources: list[tuple[str, str]] | None = None,
        extra: str = "",
        from_start: bool = True,
        url: str = TLS_URL,
        templates: dict[str, str] | None = None,
    ) -> None:
        """``sources``: (path, kind) pairs; the default is the combined access log + error log."""
        chosen = sources or [(ACCESS, "nginx_access"), (ERROR, "nginx_error")]
        blocks = "".join(
            f'[[sources]]\npath = "{path}"\nkind = "{kind}"\n'
            + (f"log_format = '{(templates or {})[path]}'\n" if path in (templates or {}) else "")
            + (f'timestamp_timezone = "{NGINX_TZ}"\n' if kind == "nginx_error" else "")
            + "\n"
            for path, kind in chosen
        )
        body = (
            f'[server]\nurl = "{url}"\napi_key_file = "{KEY_FILE}"\ntimeout_seconds = 5\n\n'
            f'[collector]\nstate_dir = "{STATE_DIR}"\nhost_ip = "{self.ip()}"\n\n'
            f"[options]\nflush_interval_seconds = 0.3\nfrom_start = {str(from_start).lower()}\n"
            f"include_raw = {str(include_raw).lower()}\n\n"
            "[retry]\nbase_delay_seconds = 0.2\nmax_delay_seconds = 1\nmax_attempts = 4\n\n"
            f'[web]\nemit = "{emit}"\nerror_min_level = "{error_min_level}"\n{extra}\n' + blocks
        )
        self.lab.put_file(self.container, CONFIG, body, mode="0640", owner="root:soc-collector")
        self.lab.put_file(self.container, KEY_FILE, api_key + "\n", mode="0600", owner="soc-collector:soc-collector")  # fmt: skip
        self.lab.put_file(self.container, "/opt/lab/run-collector.sh", _LAUNCHER, mode="0755")

    def nginx_version(self) -> str:
        out = self.sh("nginx -v 2>&1")
        return str(out.stdout).strip()
