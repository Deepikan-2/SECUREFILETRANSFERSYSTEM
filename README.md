# Secure File Transfer Monitoring System

A lightweight enterprise-style file monitoring system built with Python + Flask.

---

## Features

- **File Upload** with drag & drop UI
- **AES-128 Encryption** (Fernet) on every uploaded file
- **SHA-256 Integrity Hashing** for tamper detection
- **Threat Detection**: suspicious extensions, oversized files, double extensions, hidden files
- **Real-time File Monitoring** via Watchdog (detects new/modified/deleted files)
- **Security Alerts** with severity levels (high / medium / low)
- **Live Dashboard** with stats, logs, and alerts
- **SQLite Database** for all logs and alerts

---

## Project Structure

```
SecureFileTransferSystem/
├── app.py          ← Flask routes & app startup
├── monitor.py      ← Watchdog file monitoring + threat detection
├── encrypt.py      ← Fernet encryption / decryption / hashing
├── database.py     ← SQLite operations (logs, alerts, stats)
├── requirements.txt
├── secret.key      ← Auto-generated encryption key (DO NOT share)
├── file_monitor.db ← SQLite database (auto-created)
├── uploads/        ← Uploaded & encrypted files stored here
├── downloads/      ← Decrypted files saved here temporarily
├── templates/
│   └── index.html  ← Full dashboard UI
└── static/
    └── style.css   ← Custom styles
```

---

## Setup Instructions

### 1. Install Python 3.12+
Download from https://www.python.org/downloads/
> Make sure to check "Add Python to PATH" during install.

### 2. Create Virtual Environment
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Mac/Linux
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the App
```bash
python app.py
```

### 5. Open Dashboard
Visit: http://127.0.0.1:5000

---

## How It Works

| Phase | What Happens |
|-------|-------------|
| Upload | User drops a file → saved to uploads/ |
| Hash | SHA-256 computed for integrity verification |
| Threat Scan | Checks extension, size, double-extension masking |
| Encrypt | Fernet AES-128 encrypts the file, original deleted |
| Log | Action saved to SQLite database |
| Alert | If suspicious, alert logged with severity |
| Monitor | Watchdog watches uploads/ folder for any changes |
| Download | Decrypts file on demand and serves it |

---

## Threat Detection Rules

| Rule | Trigger | Severity |
|------|---------|----------|
| Suspicious Extension | .exe, .bat, .ps1, .dll, etc. | High |
| Oversized File | > 50 MB | Medium |
| Double Extension | report.pdf.exe | High |
| Hidden File | Filename starts with . | Low |

---

## Future Enhancements

- [ ] Login system with Flask-Login
- [ ] Email alerts via smtplib
- [ ] VirusTotal API integration
- [ ] PDF audit report generation
- [ ] Role-based access (admin / viewer)
- [ ] Real-time notifications via WebSocket
