# syntax=docker/dockerfile:1
FROM python:3.11-slim

# Install system dependencies and Python requirements
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY . .

# Enforce Semgrep policies during the image build
RUN pip install --no-cache-dir semgrep \
    && semgrep --error --config semgrep/ci.yml \
    && pip uninstall -y semgrep

# Configure Flask
ENV FLASK_APP=app.py \
    FLASK_RUN_HOST=0.0.0.0 \
    FLASK_RUN_PORT=5000

EXPOSE 5000

CMD ["python", "app.py"]
