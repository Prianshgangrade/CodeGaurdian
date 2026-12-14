# Build context is the REPO ROOT:  docker build -f services/report_validator_agent/Dockerfile -t cg-report-validator-agent .
# (the image needs common/ and, for agents, rag/ next to the service folder). No secrets: all config arrives as env vars.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PORT=8004 WORK_DIR=/work
WORKDIR /app
COPY services/report_validator_agent/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt
COPY common ./common
COPY rag ./rag
COPY services/__init__.py ./services/__init__.py
COPY services/report_validator_agent ./services/report_validator_agent
RUN useradd --system --uid 10001 --create-home app && mkdir -p /work && chown -R app:app /work
USER app
EXPOSE 8004
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['PORT'], timeout=4)"
CMD ["python", "-m", "services.report_validator_agent.a2a_server"]
