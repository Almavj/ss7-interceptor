# Production Dockerfile for SS7 Interceptor
FROM python:3.12-slim AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    libsctp-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
WORKDIR /app
COPY requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# Runtime stage
FROM python:3.12-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    libsctp1 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r ss7 && useradd -r -g ss7 -d /app -s /sbin/nologin ss7

# Create directories
RUN mkdir -p /app /etc/ss7-interceptor/tls /var/log/ss7-interceptor \
    && chown -R ss7:ss7 /app /etc/ss7-interceptor /var/log/ss7-interceptor

WORKDIR /app

# Copy Python environment from builder
COPY --from=builder /opt/venv /opt/venv

# Copy application
COPY --chown=ss7:ss7 . .

# Ensure Python can find installed packages
ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONPATH="/app"

# Switch to non-root user
USER ss7

# Expose ports
EXPOSE 8080 9090

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8080/health/live', timeout=3).raise_for_status()"

# Run application
CMD ["python", "main.py"]