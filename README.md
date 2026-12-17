# PawStay — Sistem Penitipan Hewan (Secure Containerized Application)

Aplikasi web **Sistem Penitipan Hewan** berbasis **Python + Flask + SQLite** yang dikemas ke dalam **Docker Container** dengan penerapan *Security Assessment* dan *Security Hardening* (Authentication, RBAC, Least Privilege, Secret Management, Non-Root Container, dan Zero Trust Audit Logging).

---

## 1. Fitur Utama Aplikasi
1. **Dashboard**: Ringkasan total hewan terdaftar, jumlah jadwal aktif, total layanan *Grooming* / *Titip Inap*, serta jadwal dan catatan kesehatan terbaru.
2. **Data Hewan Peliharaan (`/pets`)**: Melihat, mencari, menambah, mengubah, dan menghapus data hewan serta kontak pemilik.
3. **Jadwal Paket Layanan (`/schedules`)**: Mengelola jadwal **Grooming** dan **Titip Inap** lengkap dengan filter jenis layanan & status (`Terjadwal`, `Berlangsung`, `Selesai`).
4. **Riwayat Vaksin & Kondisi Hewan (`/health`)**: Mencatat riwayat vaksinasi, kondisi kesehatan, alergi, dan catatan petugas/dokter.
5. **Admin Panel & Audit Log (`/admin`)**: Khusus role `ADMIN` untuk melihat status keamanan container (OS user, UID, non-root check), menambah pengguna, dan memantau *Audit Log*.

---

## 2. Struktur Proyek
```text
MiniProject/
├── app.py
├── requirements.txt
├── Dockerfile
├── .dockerignore
├── .env.example
├── .gitignore
├── README.md
└── templates/
    ├── base.html
    ├── login.html
    ├── dashboard.html
    ├── pets.html
    ├── schedules.html
    ├── health.html
    ├── admin.html
    └── 403.html
```

---

## 3. Persiapan Secret (Tanpa Hard-Code)
Salin `.env.example` menjadi `.env`, lalu isi password akun awal dan secret key Anda:

**PowerShell:**
```powershell
Copy-Item .env.example .env
```
Edit file `.env` (file `.env` otomatis diabaikan oleh `.gitignore` dan `.dockerignore` sehingga tidak masuk ke GitHub maupun Docker image).

---

## 4. Menjalankan Aplikasi

### Opsi A — Menggunakan Docker (Direkomendasikan)
1. **Build Docker Image**
   ```powershell
   docker build -t pawstay-app .
   ```
2. **Jalankan Docker Container dengan Environment File**
   ```powershell
   docker run -d -p 8080:8080 --env-file .env --name pawstay-container pawstay-app
   ```
   *(Opsional, agar data SQLite tetap tersimpan saat container dihapus, tambahkan volume `-v pawstay_data:/app/data`)*:
   ```powershell
   docker run -d -p 8080:8080 --env-file .env -v pawstay_data:/app/data --name pawstay-container pawstay-app
   ```
3. **Verifikasi Container**
   ```powershell
   docker images
   docker ps
   ```
4. **Akses di Browser**: `http://localhost:8080`

### Opsi B — Menjalankan Lokal di VS Code (Python)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

---

## 5. Pengujian Keamanan (5 Test Wajib)

1. **Test 1 — Login Berhasil**: Masuk di `/login` dengan username & password `ADMIN` atau `USER` yang disetel di `.env` → diarahkan ke Dashboard.
2. **Test 2 — Password Salah**: Masukkan username valid dengan password salah → login ditolak (`Username atau password salah`) dan tercatat di `audit_logs` sebagai `LOGIN_FAILED`.
3. **Test 3 — User Mengakses Halaman Admin**: Login sebagai `USER`, lalu buka `http://localhost:8080/admin` (atau klik **Admin Panel**) → muncul halaman **403 — ACCESS DENIED** dan tercatat sebagai `ACCESS_DENIED`.
4. **Test 4 — Secret Management**: Periksa `app.py` dan `Dockerfile` — tidak ada password atau `SECRET_KEY` yang ditulis langsung (*hard-coded*); semua diambil dari `os.environ` (`FLASK_SECRET_KEY`, `ADMIN_PASSWORD`, `USER_PASSWORD`), dan `.env` dikecualikan lewat `.dockerignore`.
5. **Test 5 — Container Non-Root**:
   ```powershell
   docker exec pawstay-container id
   ```
   Output menunjukkan `uid=10001(appuser) gid=10001(appgroup)` (bukan `uid=0(root)`), atau lihat langsung di halaman `/admin` pada bagian **Verifikasi Keamanan Runtime & Container**.

---

## 6. Security Audit Matrix

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | User Account | Credential theft / brute-force | Password plaintext atau lemah | High | Password hashing (`Werkzeug` PBKDF2/scrypt) & minimal 8 karakter | Fixed |
| 2 | Database SQLite | Unauthorized modification | Tidak ada pemisahan akses data | High | Authentication wajib + RBAC (`ADMIN` CRUD, `USER` Read-only) | Fixed |
| 3 | Source Code & Image | Secret leakage | Password/key di-hardcode atau terbawa image | High | Environment variable (`.env`) + `.dockerignore` + `.gitignore` | Fixed |
| 4 | Docker Container | Privilege escalation | Container berjalan sebagai `root` | Medium | Non-root user (`appuser`, UID `10001`) + image `python:3.11-slim` | Fixed |
| 5 | Web Endpoint (`/admin`, POST) | Unauthorized operation & CSRF | Akses endpoint admin oleh user biasa | High | Decorator `@role_required("ADMIN")`, CSRF token, & Audit Logging | Fixed |
