FROM python:3.12-slim

LABEL org.opencontainers.image.title="policygate" \
      org.opencontainers.image.description="Policy-as-code authorization gateway for agent tool calls, zero dependencies" \
      org.opencontainers.image.source="https://github.com/huzjie/policygate" \
      org.opencontainers.image.licenses="MIT"

RUN useradd -r -u 10001 -m -s /usr/sbin/nologin policygate

WORKDIR /app

COPY policygate/ ./policygate/
COPY configs/ ./configs/
COPY tools/ ./tools/
COPY scripts/ ./scripts/
COPY README.md LICENSE ./

RUN python -m compileall -q policygate && python tools/check_deps.py

USER policygate

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0 \
    POLICYGATE_HOME=/var/lib/policygate

VOLUME ["/var/lib/policygate"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; \
        sys.exit(0) if urllib.request.urlopen('http://127.0.0.1:8787/healthz',timeout=2) else sys.exit(1)"

ENTRYPOINT ["python", "-m", "policygate"]
CMD ["--db", "/var/lib/policygate/policygate.db",
     "serve", "--transport", "http", "--host", "0.0.0.0", "--port", "8787"]
