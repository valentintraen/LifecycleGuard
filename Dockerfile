FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS python
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH" DJANGO_SETTINGS_MODULE=config.settings

FROM python AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-cache
COPY . .
# The settings require these variables; collecting files uses none of them.
RUN ENCRYPTION_KEY=$(printf 'x%.0s' $(seq 43)) \
    SECRET_KEY=x SITE_HOST=x DB_HOST=x DB_NAME=x DB_USER=x DB_PASSWORD=x \
    python manage.py collectstatic --noinput

# pg_dump makes the backups: its version must not be older than the one of the image of `db`.
FROM python
RUN apt-get update -qq \
    && apt-get install -qq --yes --no-install-recommends postgresql-client-17 > /dev/null \
    && rm -r /var/lib/apt/lists/*
# Neither uv, nor pip, nor the copy of pip that Python keeps.
RUN rm -r /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/site-packages/pip* /usr/local/bin/pip* \
    && useradd --system --uid 10001 lifecycleguard
COPY --from=build /app/.venv .venv
COPY . .
COPY --from=build /app/staticfiles staticfiles
USER lifecycleguard
EXPOSE 8000
CMD ["gunicorn", "config.wsgi", "--bind", "0.0.0.0:8000", "--workers", "3", "--threads", "4", "--timeout", "60", "--worker-tmp-dir", "/dev/shm", "--no-control-socket"]
