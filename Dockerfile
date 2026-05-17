FROM python:3.12-slim

LABEL maintainer="PHANTOM-X Security Framework"
LABEL description="Advanced Attack Surface Discovery & Security Intelligence Framework"
LABEL version="1.0.0"

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl wget git nmap dnsutils \
    libnss3 libnspr4 libdbus-1-3 libatk1.0-0 libatk-bridge2.0-0 \
    libcups2 libdrm2 libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libgbm1 libxkbcommon0 libasound2 libpango-1.0-0 \
    libpangocairo-1.0-0 libcairo2 libgdk-pixbuf2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright browsers
RUN playwright install chromium --with-deps 2>/dev/null || true

# Install optional security tools
RUN curl -sL https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_linux_amd64.zip \
    -o subfinder.zip && unzip subfinder.zip -d /usr/local/bin/ && rm subfinder.zip || true

RUN curl -sL https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip \
    -o nuclei.zip && unzip nuclei.zip -d /usr/local/bin/ && rm nuclei.zip || true

# Copy application
COPY . .

# Create output directories
RUN mkdir -p output/reports output/screenshots output/logs

# Make entrypoint executable
RUN chmod +x phantom_x.py

VOLUME ["/app/output"]

ENTRYPOINT ["python", "phantom_x.py"]
CMD ["--help"]
