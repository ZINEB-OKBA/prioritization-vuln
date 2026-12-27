# Image commune à tous les microservices Python : seul le groupe de dépendances change.
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.10 /uv /usr/local/bin/uv
ARG SERVICE
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUNBUFFERED=1 PATH=/app/.venv/bin:$PATH
# LightGBM a besoin de la bibliothèque OpenMP
RUN if [ "$SERVICE" = ia ]; then apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*; fi
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-default-groups --group "$SERVICE"
COPY services/common/vpp_common ./vpp_common
COPY services/${SERVICE} ./
RUN useradd --uid 1000 --create-home app && mkdir -p data reports && chown app data reports
USER app
EXPOSE 8000
ENV SERVICE=${SERVICE}
CMD ["sh", "-c", "exec uvicorn ${SERVICE}_service.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
