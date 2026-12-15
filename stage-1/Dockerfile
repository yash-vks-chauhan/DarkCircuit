FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
WORKDIR /app
COPY service.py model.py validation.py journal.py ./
RUN mkdir -p /data && chown 65534:65534 /data
USER 65534:65534
EXPOSE 8080
CMD ["python", "service.py"]
