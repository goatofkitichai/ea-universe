FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py index.html ./
COPY backtests ./backtests

ENV EA_UNIVERSE_DATA_DIR=/data
ENV PORT=8080

RUN mkdir -p /data/telemetry

EXPOSE 8080

CMD ["sh", "-c", "uvicorn server:app --host 0.0.0.0 --port ${PORT:-8080}"]
