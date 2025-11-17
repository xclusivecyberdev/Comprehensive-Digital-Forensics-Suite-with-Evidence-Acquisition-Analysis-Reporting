FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    make \
    libssl-dev \
    libffi-dev \
    python3-dev \
    git \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Install the package
RUN pip install -e .

# Create data directories
RUN mkdir -p /data/evidence /data/cases /data/reports

# Expose web interface port
EXPOSE 5000

# Set environment variables
ENV FLASK_APP=forensics_suite.web.app
ENV PYTHONUNBUFFERED=1

# Default command - start web interface
CMD ["python", "-m", "forensics_suite.web.app"]
