# SRE Incident Kit: the Incident Console with all seven tools, in one image.
#
#   docker build -t sre-incident-kit:0.1.0 .
#   docker compose up            # see compose.yaml; needs $SRE_KIT_DASHBOARD_TOKEN
#
# The image has no kubectl, helm, kind, docker, ssh or git. `lab`, `practice` and
# execution of fixes are for your own machine; inside the container they report what
# is missing and do nothing. Secrets come only from environment variables.

# python:3.12.16-slim-bookworm, pinned by digest (Docker Hub, 2026-12-19)
ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

FROM ${PYTHON_IMAGE} AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
COPY fixtures ./fixtures
COPY deploy/detection-pack ./deploy/detection-pack
RUN pip install --no-cache-dir --disable-pip-version-check --prefix=/install ".[slack]"

FROM ${PYTHON_IMAGE}
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin srekit \
 && mkdir -p /data /config \
 && chown 10001:10001 /data
COPY --from=build /install /usr/local
# State (incidents, postmortems, demo database under /data/demo) lives on the volume.
# An optional config file is read from /config/sre-kit.yaml (the working directory).
ENV SRE_KIT_HOME=/data \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001
WORKDIR /config
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["sre-kit"]
# Listening beyond localhost inside the container needs $SRE_KIT_DASHBOARD_TOKEN; the
# console refuses to start without it. Add --demo for the demo (its own database, never executes).
CMD ["ui", "--host", "0.0.0.0", "--port", "8000"]
