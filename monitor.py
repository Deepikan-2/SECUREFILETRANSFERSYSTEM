import os
import time
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from database import log_file_action, log_alert
from encrypt import hash_file, get_file_size

# ─── Threat Detection Rules ───────────────────────────────────────────────────

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".sh", ".ps1", ".vbs", ".js",
    ".msi", ".dll", ".scr", ".com", ".pif", ".jar", ".hta",
    ".reg", ".wsf", ".lnk"
}

MAX_FILE_SIZE_MB = 50  # Alert if file exceeds this size
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024


def analyze_threat(filepath):
    """
    Analyze a file for suspicious characteristics.
    Returns (status, alerts[]) where status is 'normal' or 'suspicious'.
    """
    filename = os.path.basename(filepath)
    ext = os.path.splitext(filename)[1].lower()
    alerts = []
    status = "normal"

    # Check 1: Suspicious extension
    if ext in SUSPICIOUS_EXTENSIONS:
        alerts.append({
            "type": "SUSPICIOUS_EXTENSION",
            "description": f"File '{filename}' has a potentially dangerous extension: {ext}",
            "severity": "high"
        })
        status = "suspicious"

    # Check 2: Oversized file
    try:
        size = get_file_size(filepath)
        if size > MAX_FILE_SIZE_BYTES:
            size_mb = size / (1024 * 1024)
            alerts.append({
                "type": "OVERSIZED_FILE",
                "description": f"File '{filename}' is {size_mb:.1f} MB, exceeding the {MAX_FILE_SIZE_MB} MB limit.",
                "severity": "medium"
            })
            status = "suspicious"
    except:
        pass

    # Check 3: Double extension (e.g., report.pdf.exe)
    parts = filename.split(".")
    if len(parts) > 2:
        inner_ext = "." + parts[-2].lower()
        if inner_ext in {".pdf", ".doc", ".docx", ".txt", ".jpg", ".png"}:
            if ext in SUSPICIOUS_EXTENSIONS:
                alerts.append({
                    "type": "DOUBLE_EXTENSION",
                    "description": f"File '{filename}' uses double extension masking — possible disguised executable.",
                    "severity": "high"
                })
                status = "suspicious"

    # Check 4: Hidden file (starts with dot)
    if filename.startswith("."):
        alerts.append({
            "type": "HIDDEN_FILE",
            "description": f"Hidden file detected: '{filename}'",
            "severity": "low"
        })

    return status, alerts


# ─── Watchdog Event Handler ───────────────────────────────────────────────────

class SecureFileEventHandler(FileSystemEventHandler):

    def on_created(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        filename = os.path.basename(filepath)

        # Skip encrypted files and temp files
        if filename.endswith(".enc") or filename.startswith("~"):
            return

        ext = os.path.splitext(filename)[1].lower()
        size = get_file_size(filepath)
        file_hash = hash_file(filepath)
        status, threat_alerts = analyze_threat(filepath)

        log_file_action(
            filename=filename,
            action="DETECTED",
            filepath=filepath,
            filesize=size,
            filetype=ext,
            status=status,
            file_hash=file_hash
        )

        for alert in threat_alerts:
            log_alert(
                filename=filename,
                alert_type=alert["type"],
                description=alert["description"],
                severity=alert["severity"]
            )

        print(f"[MONITOR] Detected: {filename} | Status: {status.upper()}")

    def on_modified(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        filename = os.path.basename(filepath)

        if filename.endswith(".enc") or filename.startswith("~"):
            return

        log_file_action(
            filename=filename,
            action="MODIFIED",
            filepath=filepath,
            filesize=get_file_size(filepath),
            filetype=os.path.splitext(filename)[1].lower(),
            status="normal"
        )
        print(f"[MONITOR] Modified: {filename}")

    def on_deleted(self, event):
        if event.is_directory:
            return
        filename = os.path.basename(event.src_path)
        log_file_action(
            filename=filename,
            action="DELETED",
            filepath=event.src_path,
            status="normal"
        )
        print(f"[MONITOR] Deleted: {filename}")

    def on_moved(self, event):
        if event.is_directory:
            return
        filename = os.path.basename(event.src_path)
        dest = os.path.basename(event.dest_path)
        log_file_action(
            filename=filename,
            action=f"MOVED → {dest}",
            filepath=event.dest_path,
            status="normal"
        )
        print(f"[MONITOR] Moved: {filename} → {dest}")


# ─── Monitor Controller ───────────────────────────────────────────────────────

class FileMonitor:
    def __init__(self, watch_path):
        self.watch_path = watch_path
        self.observer = Observer()
        self._running = False

    def start(self):
        os.makedirs(self.watch_path, exist_ok=True)
        event_handler = SecureFileEventHandler()
        self.observer.schedule(event_handler, self.watch_path, recursive=True)
        self.observer.start()
        self._running = True
        print(f"[MONITOR] Watching: {os.path.abspath(self.watch_path)}")

    def stop(self):
        if self._running:
            self.observer.stop()
            self.observer.join()
            self._running = False
            print("[MONITOR] Stopped.")

    def is_running(self):
        return self._running


# Singleton monitor instance
_monitor_instance = None

def start_monitor(path="uploads"):
    global _monitor_instance
    if _monitor_instance is None or not _monitor_instance.is_running():
        _monitor_instance = FileMonitor(path)
        _monitor_instance.start()

def stop_monitor():
    global _monitor_instance
    if _monitor_instance:
        _monitor_instance.stop()
