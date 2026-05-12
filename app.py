import os
import json
from flask import (Flask, render_template, request, jsonify,
                   send_file, redirect, url_for, flash)
from werkzeug.utils import secure_filename

from database import (init_db, log_file_action, log_alert, get_logs,
                      get_alerts, get_statistics, resolve_alert, get_file_by_id)
from encrypt import encrypt_file, decrypt_file, hash_file, get_file_size
from monitor import start_monitor, analyze_threat

# ─── App Configuration ────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = "sfts_secret_2024_change_in_production"

UPLOAD_FOLDER = "uploads"
LOG_FOLDER = "logs"
DECRYPT_FOLDER = "downloads"

ALLOWED_EXTENSIONS = {
    "txt", "pdf", "png", "jpg", "jpeg", "gif", "csv", "xlsx",
    "docx", "zip", "mp4", "mp3", "json", "xml", "log"
}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB

for folder in [UPLOAD_FOLDER, LOG_FOLDER, DECRYPT_FOLDER]:
    os.makedirs(folder, exist_ok=True)


def allowed_file(filename):
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return ext in ALLOWED_EXTENSIONS


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def dashboard():
    stats = get_statistics()
    recent_logs = get_logs(limit=10)
    recent_alerts = get_alerts(limit=5, unresolved_only=True)
    return render_template("index.html",
                           stats=stats,
                           recent_logs=recent_logs,
                           recent_alerts=recent_alerts)


@app.route("/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify({"success": False, "message": "No file part in request."}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"success": False, "message": "No file selected."}), 400

    filename = secure_filename(file.filename)
    ext = os.path.splitext(filename)[1].lower().lstrip(".")

    # Save original file temporarily
    save_path = os.path.join(UPLOAD_FOLDER, filename)
    file.save(save_path)

    # File info
    size = get_file_size(save_path)
    file_hash = hash_file(save_path)

    # Threat analysis
    status, threat_alerts = analyze_threat(save_path)

    # Encrypt the file
    enc_path = encrypt_file(save_path)
    enc_filename = os.path.basename(enc_path)

    # Log to DB
    log_file_action(
        filename=filename,
        action="UPLOADED",
        filepath=enc_path,
        filesize=size,
        filetype=ext,
        status=status,
        encrypted=1,
        file_hash=file_hash
    )

    # Log any alerts
    for alert in threat_alerts:
        log_alert(
            filename=filename,
            alert_type=alert["type"],
            description=alert["description"],
            severity=alert["severity"]
        )

    response = {
        "success": True,
        "filename": filename,
        "encrypted_as": enc_filename,
        "size": _format_size(size),
        "hash": file_hash[:16] + "...",
        "status": status,
        "alerts": len(threat_alerts),
        "message": f"File uploaded {'and flagged as suspicious' if status == 'suspicious' else 'successfully'}."
    }

    return jsonify(response), 200


@app.route("/download/<int:file_id>")
def download_file(file_id):
    entry = get_file_by_id(file_id)
    if not entry:
        return jsonify({"error": "File not found in records."}), 404

    enc_path = entry.get("filepath", "")
    if not enc_path or not os.path.exists(enc_path):
        return jsonify({"error": "Encrypted file not found on disk."}), 404

    # Decrypt to downloads folder
    original_name = entry["filename"]
    output_path = os.path.join(DECRYPT_FOLDER, original_name)
    result = decrypt_file(enc_path, output_path)

    if not result:
        return jsonify({"error": "Decryption failed."}), 500

    log_file_action(
        filename=original_name,
        action="DOWNLOADED",
        filepath=enc_path,
        filesize=entry.get("filesize", 0),
        filetype=entry.get("filetype", ""),
        status="normal"
    )

    return send_file(result, as_attachment=True, download_name=original_name)


@app.route("/api/logs")
def api_logs():
    limit = request.args.get("limit", 50, type=int)
    logs = get_logs(limit=limit)
    return jsonify(logs)


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 20, type=int)
    unresolved = request.args.get("unresolved", "false").lower() == "true"
    alerts = get_alerts(limit=limit, unresolved_only=unresolved)
    return jsonify(alerts)


@app.route("/api/stats")
def api_stats():
    return jsonify(get_statistics())


@app.route("/api/alerts/resolve/<int:alert_id>", methods=["POST"])
def api_resolve_alert(alert_id):
    resolve_alert(alert_id)
    return jsonify({"success": True, "message": f"Alert {alert_id} resolved."})


@app.route("/api/monitor/status")
def monitor_status():
    return jsonify({"status": "running", "path": os.path.abspath(UPLOAD_FOLDER)})


# ─── Helper ───────────────────────────────────────────────────────────────────

def _format_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / (1024 ** 2):.1f} MB"
    return f"{size_bytes / (1024 ** 3):.1f} GB"


# ─── Startup ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("  Secure File Transfer Monitoring System")
    print("=" * 50)
    init_db()
    start_monitor(UPLOAD_FOLDER)
    app.run(debug=True, use_reloader=False)
