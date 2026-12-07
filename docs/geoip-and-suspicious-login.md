# GeoIP and suspicious-login detection (Day 15)

Design and limits: [ADR-0017](adr/0017-geoip-and-suspicious-login.md). This page is the operator guide.

## What it does

* Looks up the country, city and coordinates of **public** source IPs in a **local** database file.
* Two rules (both **off until an admin enables them** on the Rules page):
  * `auth.new_country_login`: an established account logs in from a country it has not used recently. Low.
  * `auth.impossible_travel`: two consecutive logins too far apart for the elapsed time. Medium.
  * Either rises to High when 5 or more failed logins from the *same source IP* came just before the
    successful one.
* Nothing is blocked or changed. Alerts say what was compared and carry the database build date.

## Setting it up

1. Choose a MaxMind-format city database and **accept its licence yourself**:
   MaxMind GeoLite2-City (free account and key; weekly updates) or DB-IP City Lite (CC BY 4.0, attribution
   required; monthly). A country-only database works for `auth.new_country_login` only.
2. Place the `.mmdb` file outside the repository (`.gitignore` the folder if it is inside) and mount it
   read-only; with Compose, uncomment the volume in `docker-compose.yml` and set
   `SOC_GEOIP_DB_PATH=/var/lib/soc-lite/geoip/city.mmdb` in `.env`.
3. Restart the backend. The log shows `geoip.database_loaded` with the build date, or
   `geoip.database_unusable` if the file is missing or corrupt (detection continues without it).
4. Enable the rules on the Rules page and review the thresholds.
5. To update: replace the file and restart. Keep the database current; stale records misplace addresses,
   and each alert's `details.geoip_db_build` shows how old the data was.

Without a database an enabled geo rule is reported under `rules_skipped` with reason `geoip_unavailable`
in the `POST /detection/run` response and logged as `detection.rule_skipped_no_geoip`.

## Reading an alert

Treat it as a question for the user ("was this you?"), not a verdict. Common benign causes: VPN or
corporate proxy, mobile carrier, cloud-hosted or CI clients, travel, an out-of-date database record.
Stronger cause for concern: the login followed failed attempts from the same address (High), or the
account has no VPN use and the location is implausible.

## Privacy and retention

* IP addresses never leave the host for geolocation.
* Locations are not stored on events or in `metadata`; they are recomputed at detection time.
* Alerts keep country codes, distance, speed, timings and the database build date; no coordinates.
* Events are kept for `SOC_EVENT_RETENTION_DAYS` (default 30), which also bounds the baseline the
  new-country rule can see; alerts follow the alert retention.
* A person's travel pattern can be inferred from these alerts: restrict the Alerts pages to the roles
  that need them (they are already limited by role).

## Accuracy limits

GeoIP maps address blocks to a best guess; it is wrong often at city level and sometimes at country
level. Accuracy radii in the database are used to reduce false "travel" but are themselves estimates.
VPNs and proxies hide real attackers as well as create false alerts. No precision or recall has been
measured for these rules: the defaults are reasoned starting points only.

## Testing

Unit tests build a synthetic MMDB (`backend/tests/geo_fixture.py`, using the dev-only `mmdb-writer`) with
invented places on real public ranges; no real GeoIP data or network is used.
Run: `uv run pytest tests/unit/geoip tests/unit/detection/test_geo_rules.py` and, with
`TEST_MONGODB_URI` set, `tests/integration/test_geo_detection.py`.
