FROM python:3.12-slim

# Prevent Python from buffering stdout/stderr or writing .pyc files
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY core/ ./core/
COPY honeypot/ ./honeypot/
COPY dashboard/ ./dashboard/
COPY scripts/ ./scripts/

RUN mkdir -p /app/data