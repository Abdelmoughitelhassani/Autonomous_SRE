# One parameterised image for every Python component of the sandbox
# (services, migrations, seeder, traffic generator, tests).
#   docker build -f sandbox/Dockerfile --build-arg SERVICE_PATH=sandbox/order_service .
# The shared layer (common requirements) is built once and cached for all.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY sandbox/common/requirements.txt /app/common/requirements.txt
RUN pip install -r /app/common/requirements.txt

COPY sandbox/common /app/common

# Component-specific dependencies (seeder, tests) are installed *before* the
# source is copied so that code changes never invalidate the pip layer.
# The default points at the common file, which is a cached no-op.
ARG REQUIREMENTS_FILE=sandbox/common/requirements.txt
COPY ${REQUIREMENTS_FILE} /app/extra-requirements.txt
RUN pip install --retries 10 --timeout 60 -r /app/extra-requirements.txt

ARG SERVICE_PATH
COPY ${SERVICE_PATH} /app/service

ARG SERVICE_VERSION=1.0.0
ENV SERVICE_VERSION=${SERVICE_VERSION} \
    PYTHONPATH=/app/common:/app/service

USER app
WORKDIR /app/service
# The command is set per service in docker-compose.yml.
