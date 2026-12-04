import os
import re
import json
import base64
import hashlib
import sqlite3
import subprocess
import platform
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import Flask, render_template, request, jsonify, send_file, abort

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "cybermirror.db"
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB file selection limit
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_BASE = "https://www.virustotal.com/api/v3"


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk TEXT NOT NULL,
                summary TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_scan(scan_type, target, risk, summary, details):
    created = datetime.now().astimezone().isoformat(timespec="seconds")
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO scans(scan_type,target,risk,summary,details,created_at) VALUES(?,?,?,?,?,?)",
            (scan_type, target, risk, summary, json.dumps(details), created)
        )
        return cur.lastrowid, created


def powershell(command, timeout=18):
    """Run a read-only PowerShell query. No system settings are changed."""
    if platform.system() != "Windows":
        return None, "System scan is designed for Windows. Run this module on a Windows PC."
    candidates = ["powershell", "pwsh"]
    last_error = "PowerShell was not found."
    for exe in candidates:
        try:
            result = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
            )
            if result.returncode == 0:
                return result.stdout.strip(), None
            last_error = (result.stderr or result.stdout or "PowerShell command failed.").strip()[:500]
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            return None, "Windows check timed out."
        except Exception as exc:
            last_error = str(exc)
    return None, last_error


def system_scan():
    checks = []

    out, err = powershell(
        "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"
    )
    if err:
        checks.append({"name": "Windows Firewall", "status": "Unavailable", "level": "info", "detail": err})
    else:
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            disabled = [x.get("Name", "Profile") for x in data if x.get("Enabled") is False]
            if disabled:
                checks.append({"name": "Windows Firewall", "status": "Attention", "level": "high",
                               "detail": "Firewall disabled for: " + ", ".join(disabled)})
            else:
                checks.append({"name": "Windows Firewall", "status": "Enabled", "level": "good",
                               "detail": "Firewall reports enabled for the available profiles."})
        except Exception:
            checks.append({"name": "Windows Firewall", "status": "Unknown", "level": "info",
                           "detail": "Could not interpret the PowerShell response."})

    out, err = powershell(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json -Compress"
    )
    if err:
        checks.append({"name": "Microsoft Defender", "status": "Unavailable", "level": "info", "detail": err})
    else:
        try:
            data = json.loads(out)
            enabled = data.get("AntivirusEnabled") is True
            realtime = data.get("RealTimeProtectionEnabled") is True
            if enabled and realtime:
                checks.append({"name": "Microsoft Defender", "status": "Active", "level": "good",
                               "detail": "Antivirus and real-time protection report enabled. Signature update: " +
                               str(data.get("AntivirusSignatureLastUpdated", "not reported"))})
            else:
                checks.append({"name": "Microsoft Defender", "status": "Attention", "level": "high",
                               "detail": f"Antivirus enabled: {enabled}; real-time protection enabled: {realtime}."})
        except Exception:
            checks.append({"name": "Microsoft Defender", "status": "Unknown", "level": "info",
                           "detail": "Could not interpret Defender status."})

    # Windows Update service status is a useful indicator, not proof that no updates are pending.
    out, err = powershell(
        "Get-Service wuauserv | Select-Object Status,StartType | ConvertTo-Json -Compress"
    )
    if err:
        checks.append({"name": "Windows Update service", "status": "Unavailable", "level": "info", "detail": err})
    else:
        try:
            data = json.loads(out)
            checks.append({"name": "Windows Update service",
                           "status": str(data.get("Status", "Unknown")),
                           "level": "good" if data.get("Status") == "Running" else "info",
                           "detail": "Service state only; this does not enumerate all pending Windows updates."})
        except Exception:
            checks.append({"name": "Windows Update service", "status": "Unknown", "level": "info",
                           "detail": "Could not interpret service status."})

    out, err = powershell(
        "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,"
        "HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
        "| Where-Object {$_.DisplayName} | Select-Object -ExpandProperty DisplayName -Unique "
        "| Sort-Object | Select-Object -First 30 | ConvertTo-Json -Compress"
    )
    if err:
        checks.append({"name": "Installed applications", "status": "Unavailable", "level": "info", "detail": err})
    else:
        try:
            apps = json.loads(out) if out else []
            if isinstance(apps, str):
                apps = [apps]
            checks.append({"name": "Installed applications", "status": f"{len(apps)} listed", "level": "good",
                           "detail": "Sample of up to 30 installed desktop applications.", "items": apps})
        except Exception:
            checks.append({"name": "Installed applications", "status": "Unknown", "level": "info",
                           "detail": "Could not interpret installed application list."})

    high = sum(1 for x in checks if x["level"] == "high")
    unavailable = sum(1 for x in checks if x["level"] == "info")
    risk = "HIGH" if high else ("REVIEW" if unavailable else "LOW")
    summary = f"{high} high-priority finding(s); {unavailable} check(s) unavailable or informational."
    scan_id, created = save_scan("System", platform.node() or "This computer", risk, summary, checks)
    return {"id": scan_id, "type": "System", "target": platform.node(), "risk": risk,
            "summary": summary, "details": checks, "created_at": created,
            "notice": "Read-only checks. This scan does not change Windows settings."}


def calculate_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def vt_headers():
    return {"x-apikey": VT_API_KEY, "accept": "application/json"}


def vt_file_lookup(sha256):
    if not VT_API_KEY:
        return {"available": False, "message": "VirusTotal API key not configured. SHA-256 was generated locally."}
    try:
        response = requests.get(f"{VT_BASE}/files/{sha256}", headers=vt_headers(), timeout=20)
        if response.status_code == 404:
            return {"available": True, "found": False,
                    "message": "No existing VirusTotal report was found for this hash. No file was uploaded."}
        response.raise_for_status()
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        return {"available": True, "found": True, "malicious": malicious,
                "suspicious": suspicious, "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "message": "VirusTotal existing hash reputation retrieved. The file itself was not uploaded."}
    except requests.RequestException as exc:
        return {"available": True, "error": True, "message": f"VirusTotal request failed: {str(exc)[:250]}"}


def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Enter a website URL.")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or " " in raw:
        raise ValueError("Enter a valid http or https website URL.")
    if len(raw) > 2048:
        raise ValueError("URL is too long.")
    return raw


def vt_url_lookup(url):
    if not VT_API_KEY:
        return {"available": False, "message": "VirusTotal API key not configured. URL format was validated locally."}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        response = requests.get(f"{VT_BASE}/urls/{url_id}", headers=vt_headers(), timeout=20)
        if response.status_code == 404:
            return {"available": True, "found": False,
                    "message": "No existing VirusTotal URL report was found. The URL was not submitted automatically."}
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {"available": True, "found": True,
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "message": "Existing VirusTotal URL reputation retrieved."}
    except requests.RequestException as exc:
        return {"available": True, "error": True, "message": f"VirusTotal request failed: {str(exc)[:250]}"}


def risk_from_vt(vt):
    if vt.get("malicious", 0) > 0:
        return "HIGH"
    if vt.get("suspicious", 0) > 0:
        return "REVIEW"
    if vt.get("found"):
        return "LOW"
    return "UNKNOWN"


@app.get("/")
def index():
    with db() as conn:
        rows = conn.execute("SELECT id,scan_type,target,risk,summary,created_at FROM scans ORDER BY id DESC LIMIT 6").fetchall()
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM scans WHERE risk='HIGH'").fetchone()[0]
    return render_template("index.html", recent=[dict(r) for r in rows], total=total, high=high,
                           vt_configured=bool(VT_API_KEY), os_name=platform.system())


@app.post("/api/system-scan")
def api_system_scan():
    return jsonify(system_scan())


@app.post("/api/file-scan")
def api_file_scan():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Choose a file to scan."}), 400
    # Stream to a temporary file only for hashing; remove it immediately after use.
    import tempfile
    suffix = Path(uploaded.filename).suffix[:12]
    fd, temp_path = tempfile.mkstemp(prefix="cm_scan_", suffix=suffix)
    os.close(fd)
    try:
        uploaded.save(temp_path)
        size = os.path.getsize(temp_path)
        sha = calculate_sha256(temp_path)
        vt = vt_file_lookup(sha)
        risk = risk_from_vt(vt) if vt.get("found") else "UNKNOWN"
        if vt.get("error"):
            risk = "UNKNOWN"
        details = [
            {"name": "SHA-256", "status": "Generated", "level": "good", "detail": sha},
            {"name": "File size", "status": f"{size:,} bytes", "level": "info", "detail": "Measured locally."},
            {"name": "VirusTotal", "status": "Checked" if vt.get("found") else "Not available / no report",
             "level": "high" if vt.get("malicious", 0) else ("warning" if vt.get("suspicious", 0) else "info"),
             "detail": vt.get("message"), "reputation": vt}
        ]
        summary = f"SHA-256 generated. Reputation: {risk}."
        scan_id, created = save_scan("File", uploaded.filename, risk, summary, details)
        return jsonify({"id": scan_id, "type": "File", "target": uploaded.filename, "risk": risk,
                        "summary": summary, "details": details, "created_at": created,
                        "sha256": sha, "notice": "The selected file is hashed locally and is not uploaded to VirusTotal. Only its SHA-256 hash is queried."})
    finally:
        try:
            os.remove(temp_path)
        except OSError:
            pass


@app.post("/api/url-scan")
def api_url_scan():
    try:
        url = normalize_url(request.form.get("url"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    vt = vt_url_lookup(url)
    risk = risk_from_vt(vt)
    details = [
        {"name": "URL validation", "status": "Valid format", "level": "good", "detail": "The URL has a valid HTTP/HTTPS format. This does not prove the site is safe."},
        {"name": "VirusTotal reputation", "status": "Report found" if vt.get("found") else "No report / unavailable",
         "level": "high" if vt.get("malicious", 0) else ("warning" if vt.get("suspicious", 0) else "info"),
         "detail": vt.get("message"), "reputation": vt}
    ]
    summary = f"Website reputation result: {risk}. A valid URL is not automatically safe."
    scan_id, created = save_scan("Website", url, risk, summary, details)
    return jsonify({"id": scan_id, "type": "Website", "target": url, "risk": risk,
                    "summary": summary, "details": details, "created_at": created,
                    "notice": "This checks an existing reputation record only. It does not visit or execute website content."})


@app.get("/api/history")
def api_history():
    with db() as conn:
        rows = conn.execute("SELECT id,scan_type,target,risk,summary,created_at FROM scans ORDER BY id DESC LIMIT 100").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/report/<int:scan_id>")
def report(scan_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        abort(404)
    details = json.loads(row["details"])
    report_path = REPORT_DIR / f"CyberMirror_Report_{scan_id}.txt"
    lines = [
        "CYBERMIRROR - SCAN REPORT",
        "=" * 48,
        f"Scan ID: {row['id']}",
        f"Type: {row['scan_type']}",
        f"Target: {row['target']}",
        f"Risk: {row['risk']}",
        f"Date: {row['created_at']}",
        "",
        "SUMMARY",
        row["summary"],
        "",
        "DETAILS"
    ]
    for item in details:
        lines.append(f"- {item.get('name')}: {item.get('status')}")
        if item.get("detail"):
            lines.append(f"  {item['detail']}")
    lines += ["", "LIMITATIONS", "This report summarizes the checks performed by this prototype.",
              "A LOW or UNKNOWN result is not a guarantee that a file, website, or device is secure."]
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return send_file(report_path, as_attachment=True, download_name=report_path.name, mimetype="text/plain")


@app.get("/health")
def health():
    return jsonify({"status": "ok", "app": "CyberMirror"})


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
