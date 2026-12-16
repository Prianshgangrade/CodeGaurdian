# Build context is the REPO ROOT:  docker build -f services/orchestrator/Dockerfile -t cg-orchestrator .
# (the image needs common/ and, for agents, rag/ next to the service folder). No secrets: all config arrives as env vars.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PORT=8000 WORK_DIR=/work
WORKDIR /app
COPY services/orchestrator/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt
COPY common ./common
COPY rag ./rag
COPY services ./services
# the one-click demo scan (POST /scans/demo) copies this folder
COPY evaluation/seeded_repo ./evaluation/seeded_repo
# /state = run records, checkpoints, RAG index, reports; /uploads = unpacked zip uploads (shared read-only with repo-mcp).
# Created and owned by `app` here so the named volumes mounted over them are writable by the non-root user.
RUN useradd --system --uid 10001 --create-home app && mkdir -p /work /state /uploads && chown -R app:app /work /state /uploads
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['PORT'], timeout=4)"
CMD ["python", "-m", "services.orchestrator.main"]
