FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080 EXPOSURE_DB=/data/state/exposure.sqlite3
WORKDIR /app
COPY --chmod=0644 service.py model.py validation.py journal.py ./
RUN mkdir -p /data/state && chown 65534:65534 /data/state \
    && python -c 'from pathlib import Path; from secrets import token_bytes; Path("/app/export.key").write_bytes(token_bytes(32))' \
    && chown 65534:65534 /app/export.key && chmod 0400 /app/export.key
USER 65534:65534
EXPOSE 8080
CMD ["python", "service.py"]
