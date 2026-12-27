FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.10 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PATH=/app/.venv/bin:$PATH
COPY pyproject.toml uv.lock alembic.ini ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-default-groups --group migrate
COPY services/common/vpp_common ./vpp_common
COPY db/migrations ./db/migrations
CMD ["alembic", "upgrade", "head"]
