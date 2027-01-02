# Backend API image. The build context is the repository root.

FROM python:3.11.15-slim@sha256:90744cff8f32887f075c47d747a173ff333e9e98801667af93c357fa9f5e28ff AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

RUN pip install --no-cache-dir uv==0.13.0

# Dependencies first, so source and documentation edits reuse this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# The build backend reads the readme and both license files.
COPY README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src/ ./src/
RUN uv sync --frozen --no-dev --no-editable


FROM python:3.11.15-slim@sha256:90744cff8f32887f075c47d747a173ff333e9e98801667af93c357fa9f5e28ff AS runtime

# AGENTSHIELD_REQUIRE_AUTH=1 makes the API refuse to start without a key in
# AGENTSHIELD_API_KEYS.
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTSHIELD_REQUIRE_AUTH=1

WORKDIR /app

COPY LICENSE THIRD_PARTY_NOTICES.md ./

# Arena runs write ./data/chroma_db and cache the embedding model under HOME.
# Everything else in the image stays read-only to this user.
RUN useradd --create-home --user-group --uid 10001 --shell /usr/sbin/nologin agentshield \
    && install -d -o agentshield -g agentshield /app/data

COPY --from=builder /app/.venv /app/.venv

USER agentshield

EXPOSE 8000

# An empty ProxyHandler ignores any proxy variables Docker injects, because
# urllib does not understand CIDR entries such as 127.0.0.0/8 in no_proxy.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8000/health', timeout=4)"]

# One process and no reload: sessions, runs and rate limits live in memory.
CMD ["agentshield", "api", "--host", "0.0.0.0", "--port", "8000"]
