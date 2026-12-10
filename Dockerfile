# Thứ tự các tầng: thư viện cài trước, mã nguồn chép sau, nên sửa mã không phải tải lại gói.

FROM python:3.14.7-slim-bookworm AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Gói cho lab chạy DNS trực tiếp: BIND, nftables, NFQUEUE, công cụ bắt gói
FROM base AS lab-deps
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      bind9 bind9-utils bind9-dnsutils iproute2 nftables tcpdump \
      gcc libc6-dev libnetfilter-queue-dev \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir NetfilterQueue==1.1.0

# Ảnh chạy POPS offline: pytest và kiểm K1–K5 trên PCAP
FROM base AS app
# data/ không nằm trong ảnh: docker-compose gắn vào lúc chạy, chỉ đọc
COPY config.yaml pytest.ini README.md ./
COPY src src
COPY tools tools
COPY tests tests

# Ảnh cho lab: gói hệ thống ở trên cộng mã nguồn
FROM lab-deps AS lab
COPY --from=app /app /app
COPY lab lab
