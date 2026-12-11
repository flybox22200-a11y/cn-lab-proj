FROM node:22-bookworm-slim AS frontend
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
ENV TRAFFICLENS_EXPORT=1 NEXT_PUBLIC_HOSTED_DEMO=1 NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM python:3.12-slim-bookworm
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY --from=frontend /frontend/out ./static
ENV TRAFFICLENS_HOSTED_DEMO=1 TRAFFICLENS_STATIC_DIR=/app/static PYTHONUNBUFFERED=1
RUN useradd --create-home trafficlens
USER trafficlens
CMD ["sh", "-c", "python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
