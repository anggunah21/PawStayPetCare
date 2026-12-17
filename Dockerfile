# Menggunakan base image Python yang minimal untuk mengurangi attack surface
FROM python:3.11-slim

# Mencegah Python membuat file .pyc dan menjaga log tetap real-time
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATABASE_PATH=/app/data/petcare.db

# Direktori kerja di dalam container
WORKDIR /app

# Membuat user non-root (least privilege pada level container)
RUN groupadd --gid 10001 appgroup && \
    useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser

# Install dependency terlebih dahulu untuk memanfaatkan Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Menyalin source code aplikasi (file sensitif seperti .env dikecualikan oleh .dockerignore)
COPY app.py .
COPY templates/ ./templates/
COPY static/ ./static/

# Menyiapkan direktori database dan mengatur kepemilikan ke user non-root
RUN mkdir -p /app/data && \
    chown -R appuser:appgroup /app

# Menjalankan aplikasi sebagai non-root user (bukan root)
USER appuser

# Port aplikasi Flask
EXPOSE 8080

# Pemeriksaan kesehatan container tanpa perlu menginstal curl
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1

# Perintah utama menjalankan aplikasi web
CMD ["python", "app.py"]
