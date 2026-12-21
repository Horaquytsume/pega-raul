FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-por \
    libgl1 \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY web_gateway.py gateway_support.py ./
RUN mkdir -p /app/data

ENV DB_PATH=/app/data/analisador_links.db
EXPOSE 8000

# Keep exactly one worker: sessions and login throttles are process-local.
# For the legacy direct API deployment option, run: uvicorn api:app --app-dir backend --host 0.0.0.0 --port 8000
CMD ["uvicorn", "web_gateway:app", "--app-dir", "/app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
