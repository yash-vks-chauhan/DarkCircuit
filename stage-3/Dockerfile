FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080 EXPOSURE_DB=/data/state/exposure.sqlite3
WORKDIR /app
COPY --chmod=0644 service.py model.py validation.py journal.py versions.py dependencies.py ./
COPY --chmod=0644 dashboard.html dashboard.css dashboard.js ./
RUN mkdir -p /data/state && chown 65534:65534 /data/state
USER 65534:65534
EXPOSE 8080
CMD ["python", "service.py"]
