# Response tool image: the Incident Console plus the paging loop, for an always-on server.
# Build from the repository root:  docker build -f deploy/response/Dockerfile -t sre-incident-kit:0.10.0 .
FROM python:3.12.8-slim-bookworm AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
COPY fixtures ./fixtures
COPY deploy/detection-pack ./deploy/detection-pack
RUN pip install --no-cache-dir --prefix=/install ".[slack]"

FROM python:3.12.8-slim-bookworm
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin srekit
COPY --from=build /install /usr/local
ENV SRE_KIT_HOME=/data \
    SRE_KIT_CONFIG=/config/sre-kit.yaml \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001
WORKDIR /opt/sre-kit
VOLUME ["/data"]
EXPOSE 8000
# The console runs the paging loop in the background; --host 0.0.0.0 needs SRE_KIT_DASHBOARD_TOKEN.
CMD ["sre-kit", "ui", "--host", "0.0.0.0", "--port", "8000"]
