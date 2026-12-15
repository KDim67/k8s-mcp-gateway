# syntax=docker/dockerfile:1

FROM python:3.11-slim-bookworm AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.3 /uv /usr/local/bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --frozen --no-dev --group export --no-install-project

COPY pyproject.toml uv.lock ./
COPY src ./src
COPY scripts ./scripts

RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=cache,target=/root/.cache/huggingface \
    --mount=type=secret,id=hf_token,target=/run/secrets/hf_token,required=false \
    uv run --frozen --no-dev --group export python scripts/export_model.py

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.11-slim-bookworm AS runtime

WORKDIR /app

RUN groupadd --system --gid 1001 appgroup && \
    useradd --system --uid 1001 --gid appgroup appuser

COPY --from=build --link --chown=1001:1001 /app/.venv /app/.venv
COPY --from=build --link --chown=1001:1001 /app/model /app/model

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    MODEL_DIR="/app/model"

LABEL org.opencontainers.image.source="https://github.com/KDim67/k8s-mcp-gateway"

USER 1001:1001
EXPOSE 8090

ENTRYPOINT ["uvicorn", "classifier.app:app", "--host", "0.0.0.0", "--port", "8090"]
