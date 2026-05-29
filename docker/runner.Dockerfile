FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates git curl wget python3 python3-pip python3-venv \
    build-essential make cmake pkg-config strace \
    nodejs npm php-cli php-xml php-mbstring \
    openjdk-17-jdk maven gradle \
    ruby ruby-dev \
    golang rustc cargo \
    && rm -rf /var/lib/apt/lists/*
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    curl \
    build-essential \
    gcc \
    g++ \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    python-is-python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
CMD ["bash"]
