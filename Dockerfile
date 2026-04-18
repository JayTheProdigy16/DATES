# EVAA MDR Security Ticket Processing System

FROM python:3.11-slim

WORKDIR /home/evaa/src

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# System deps: curl for healthchecks, tini for PID 1 signal handling
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    tini \
    && rm -rf /var/lib/apt/lists/*

# Non-root user
RUN groupadd --gid 1000 evaa && \
    useradd --uid 1000 --gid evaa --shell /bin/bash --create-home evaa

# Python deps (cached layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY --chown=evaa:evaa src/ .
COPY --chown=evaa:evaa .env.example /home/evaa/

# Runtime directories
RUN mkdir -p /home/evaa/data /home/evaa/logs && \
    chown -R evaa:evaa /home/evaa

USER evaa

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -sf http://localhost:8000/health || exit 1

STOPSIGNAL SIGTERM

ENTRYPOINT ["tini", "--"]
CMD ["python", "main_production_enhanced.py"]
