# syntax=docker/dockerfile:1

# ---- builder: resolve and install locked runtime dependencies --------------------------
FROM python:3.15-slim-bookworm AS builder

# uv is copied from its official image (pinned minor version).
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Dependencies first so this layer is cached until the lockfile changes.
# --no-install-project: the app is copied as source below and run from /app.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --frozen --no-dev --no-install-project

# ---- runtime: slim image, non-root, no build tooling ------------------------------------
FROM python:3.15-slim-bookworm AS runtime

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app
COPY --from=builder --chown=app:app /app/.venv /app/.venv
COPY --chown=app:app app ./app

# Model artifacts: owner-only, on a named volume in Compose (the container root is read-only).
# The ML code refuses a directory that group/others can access.
RUN mkdir -p /var/lib/soc-lite/models \
 && chown app:app /var/lib/soc-lite/models \
 && chmod 700 /var/lib/soc-lite/models

USER 10001:10001
EXPOSE 8000

# python:slim has no curl; probe the liveness endpoint with the standard library.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "app.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
