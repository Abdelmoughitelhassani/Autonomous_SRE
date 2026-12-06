# Read-only Docker API proxy for the collector (see proxy.py and docs/cloud-security.md).
# Build context = this directory only: the image holds the interpreter and one stdlib-only script.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY proxy.py /app/proxy.py
# Not root: compose adds the socket's group (DOCKER_SOCKET_GID) as a supplementary group.
USER 10002:10002
EXPOSE 2375
ENTRYPOINT ["python", "/app/proxy.py"]
