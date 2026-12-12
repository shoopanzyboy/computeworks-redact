# Veil gateway. Credentials are NEVER baked in: mount ADC read-only at runtime (see README).
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.14 /uv /usr/local/bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv

# Dependencies first (cached layer), including the local spaCy model.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY veil ./veil
COPY config ./config

RUN useradd --create-home --uid 10001 veil && mkdir -p /app/logs && chown veil /app/logs
USER veil

ENV PATH="/app/.venv/bin:$PATH" PROVIDER=mock
EXPOSE 8000
CMD ["uvicorn", "veil.app:app", "--host", "0.0.0.0", "--port", "8000"]
