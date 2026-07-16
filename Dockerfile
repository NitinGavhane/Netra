FROM python:3.11-slim

WORKDIR /app

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies (cached layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY . .

# Run as a non-root user
RUN useradd -m netra && chown -R netra:netra /app
USER netra

# Ensure the 'scanner' package is importable and reports land in a mounted volume
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Invoke as a module so absolute 'scanner.*' imports resolve.
# Example: docker run --rm netra "https://example.com/?id=1"
ENTRYPOINT ["python", "-m", "scanner.main"]