FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && rm -rf src

# Holds no secrets: keys and tokens are read from environment variables.
COPY config.yaml ./

RUN useradd --system --uid 10001 app && mkdir data && chown app data
USER app
VOLUME /app/data
EXPOSE 8000

# The server shuts down cleanly on SIGINT.
STOPSIGNAL SIGINT
HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8000), 3).close()"

ENTRYPOINT ["ip-checker-xethhung12", "--config", "/app/config.yaml"]
CMD ["server", "--host", "0.0.0.0", "--port", "8000"]

