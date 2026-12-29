# OBSIDIAN — Dockerfile (v2)
# python:3.11-slim (Debian) tabanlı — Alpine'den çok daha güvenilir
# yara-python pip üzerinden derleniyor, sistem paketi gereksiz

FROM python:3.11-slim

# Derleme bağımlılıkları (yara-python C uzantısı için gerekli)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    gcc \
    libssl-dev \
    libjansson-dev \
    && rm -rf /var/lib/apt/lists/*

# Python analiz kütüphaneleri
RUN pip install --no-cache-dir yara-python pefile

# YARA kural setlerini çek
RUN mkdir -p /rules/yara-rules \
             /rules/signature-base \
             /rules/opensource-rules

# 1. Yara-Rules (Ana koleksiyon)
RUN git clone --depth=1 \
    https://github.com/Yara-Rules/rules.git \
    /rules/yara-rules \
    || echo "WARN: Yara-Rules klonlanamadi, devam ediliyor..."

# 2. Neo23x0/signature-base (Florian Roth koleksiyonu)
RUN git clone --depth=1 \
    https://github.com/Neo23x0/signature-base.git \
    /rules/signature-base \
    || echo "WARN: signature-base klonlanamadi, devam ediliyor..."

# 3. Open-Source-YARA-rules
RUN git clone --depth=1 \
    https://github.com/mikesxrs/Open-Source-YARA-rules.git \
    /rules/opensource-rules \
    || echo "WARN: opensource-rules klonlanamadi, devam ediliyor..."

# Analiz scripti
COPY analyze.py /analyze.py

# Çalışma dizini
WORKDIR /scan

# Giriş noktası
ENTRYPOINT ["python3", "/analyze.py"]
