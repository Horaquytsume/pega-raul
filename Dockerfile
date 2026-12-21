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
RUN mkdir -p /app/data

ENV DB_PATH=/app/data/analisador_links.db
EXPOSE 8000

# Railway injects PORT; keep 8000 as the local/default fallback.
CMD ["sh", "-c", "exec uvicorn api:app --app-dir backend --host 0.0.0.0 --port \"${PORT:-8000}\""]
