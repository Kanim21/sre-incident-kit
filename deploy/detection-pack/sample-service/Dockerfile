# sre-kit sample service. Built and loaded into kind by `sre-kit lab up`; never pushed anywhere.
FROM python:3.12.7-slim-bookworm
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sample
COPY app.py /app/app.py
USER 10001
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
ENTRYPOINT ["python", "/app/app.py"]
