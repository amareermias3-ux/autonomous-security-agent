FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    metasploit-framework \
    openssl \
    python3 \
    python3-pip \
    python3-venv \
    git \
    curl \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt --break-system-packages

COPY . .

RUN chmod +x start.sh

EXPOSE 8501
EXPOSE 55553

CMD ["./start.sh"]
