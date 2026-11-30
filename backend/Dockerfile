FROM ghcr.io/gitleaks/gitleaks:v8.30.1 AS gitleaks
FROM ghcr.io/aquasecurity/trivy:0.76.2 AS trivy
FROM python:3.11-slim

WORKDIR /app

COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# Ensure pip, setuptools and wheel are updated, install requirements using pre-compiled wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --prefer-binary -r requirements.txt

# Copy backend source
COPY . .

# Expose port
EXPOSE 8000

# Start FastAPI using Uvicorn with dynamic PORT support for PaaS (Railway / Render / Cloud Run)
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

