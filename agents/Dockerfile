# agent-orchestrator image.  Build context = agents/ only: the image cannot contain the sandbox,
# the simulator catalogue (ground truth) or the shared fault-injection library.
#   docker compose -f agents/compose.yaml build
# Base pinned by digest (2026-12-04, the python:3.12-slim already used by the 0.1.0 images): reproducible builds.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 app && mkdir /data && chown app:app /data
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --retries 10 --timeout 60 -r /app/requirements.txt

# --- tests (docker compose -f agents/compose.yaml --profile test run --rm agent-tests) ----------
FROM base AS test
COPY requirements-dev.txt /app/requirements-dev.txt
RUN pip install --retries 10 --timeout 60 -r /app/requirements-dev.txt
COPY pyproject.toml compose.yaml .env.example Dockerfile /app/
COPY sre_agents /app/sre_agents
COPY sre_eval /app/sre_eval
COPY sre_campaign /app/sre_campaign
COPY campaign /app/campaign
COPY tests /app/tests
USER app
CMD ["pytest", "-q"]

# --- pilot (Metrics v3.1 campaign runner) --------------------------------------------------------------------------
# What a paid campaign EXECUTES, and nothing else: the agents and the four modules of the campaign CLI.  No sre_eval
# (scoring, ground-truth access, scenario -> cause expectations), no campaign/ (manifests carry evaluator labels; the
# approved manifest and its pricing file are mounted read-only at run time), no tests, no scripts, no evaluation data,
# no .env.  Files are copied one by one (never copied then deleted in a later layer).
#   docker build --target pilot -t autonomous-sre/agent-orchestrator-pilot:<version> agents/
FROM base AS pilot
COPY sre_agents /app/sre_agents
COPY sre_campaign/__init__.py sre_campaign/cli.py sre_campaign/plan.py sre_campaign/runner.py sre_campaign/leak.py \
     sre_campaign/integrity.py \
     /app/sre_campaign/
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=10s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
# Default: the API with the offline provider (no LLM, no key).  A campaign is run explicitly:
#   python -m sre_campaign.cli run --manifest <mounted manifest> --eval-data <mounted dataset>
CMD ["python", "-m", "sre_agents.main"]

# --- runtime (default target) ----------------------------------------------------------------------
FROM base AS runtime
COPY sre_agents /app/sre_agents
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=10s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
CMD ["python", "-m", "sre_agents.main"]
