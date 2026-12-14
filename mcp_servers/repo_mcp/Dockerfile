# Build context is the REPO ROOT:  docker build -f mcp_servers/repo_mcp/Dockerfile -t cg-repo-mcp .
# (the image needs common/ and, for agents, rag/ next to the service folder). No secrets: all config arrives as env vars.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PORT=8101 WORK_DIR=/work
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY mcp_servers/repo_mcp/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt
COPY common ./common
COPY mcp_servers/__init__.py ./mcp_servers/__init__.py
COPY mcp_servers/repo_mcp ./mcp_servers/repo_mcp
RUN useradd --system --uid 10001 --create-home app && mkdir -p /work && chown -R app:app /work
USER app
EXPOSE 8101
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['PORT'], timeout=4)"
CMD ["python", "-m", "mcp_servers.repo_mcp.server"]
