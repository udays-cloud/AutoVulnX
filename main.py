import os
import time
import threading
import uuid
from datetime import datetime
from flask import (Flask, render_template, request,
                   jsonify, send_file, session)
import warnings
from urllib3.exceptions import InsecureRequestWarning
warnings.filterwarnings("ignore", category=InsecureRequestWarning)

import config
from core.scanner import Scanner

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

# ── Global scan state (never wiped mid-scan) ───────────────
scan_state = {
    "running": False,
    "paused": False,
    "logs": [],
    "results": {"assets": [], "vulnerabilities": []},
    "start_time": None,
    "target": None,
    "scan_id": None,
    "progress": 0,
    "total_targets": 0,
    "scan_types": [],
    "history": [],          # list of completed scan summaries
}
scanner_instance = None
scan_thread = None


# ── Pages ──────────────────────────────────────────────────
@app.route("/")
def quickstart():
    return render_template("quickstart.html", version=config.VERSION)

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", version=config.VERSION)

@app.route("/assessment")
def assessment():
    return render_template("assessment.html", version=config.VERSION)

@app.route("/vulnerabilities")
def vulnerabilities():
    return render_template("vulnerabilities.html", version=config.VERSION)

@app.route("/reports")
def reports():
    return render_template("reports.html", version=config.VERSION)

@app.route("/console")
def console():
    return render_template("console.html", version=config.VERSION)

@app.route("/history")
def history():
    return render_template("history.html", version=config.VERSION)


# ── API: Scan control ──────────────────────────────────────
@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    global scanner_instance, scan_thread, scan_state

    if scan_state["running"]:
        return jsonify({"error": "Scan already running. Stop it first."}), 400

    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()
    scan_types = data.get("scan_types", ["sqli", "xss", "ssrf"])
    auth_cookie = data.get("auth_cookie", "")
    custom_headers = data.get("custom_headers", {})

    if not target:
        return jsonify({"error": "Target URL is required"}), 400
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    scan_id = str(uuid.uuid4())[:8]

    # Save previous scan to history before overwriting
    if scan_state.get("scan_id") and scan_state["results"]["vulnerabilities"]:
        scan_state["history"].append({
            "scan_id": scan_state["scan_id"],
            "target": scan_state["target"],
            "start_time": scan_state["start_time"],
            "vuln_count": len(scan_state["results"]["vulnerabilities"]),
            "asset_count": len(scan_state["results"]["assets"]),
            "scan_types": scan_state["scan_types"],
        })

    # Reset only scan-specific fields, keep history
    history = scan_state["history"]
    scan_state.update({
        "running": True,
        "paused": False,
        "logs": [],
        "results": {"assets": [], "vulnerabilities": []},
        "start_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "scan_id": scan_id,
        "progress": 0,
        "total_targets": 0,
        "scan_types": scan_types,
        "history": history,
        "auth_cookie": auth_cookie,
        "custom_headers": custom_headers,
    })

    scanner_instance = Scanner(target, scan_types, scan_state, auth_cookie, custom_headers)
    scan_thread = threading.Thread(target=scanner_instance.run, daemon=True)
    scan_thread.start()

    return jsonify({"status": "started", "target": target, "scan_id": scan_id})


@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    if scanner_instance:
        scanner_instance.stop()
    scan_state["running"] = False
    scan_state["logs"].append(
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} — [INFO] Scan stopped by user."
    )
    return jsonify({"status": "stopped"})


@app.route("/api/scan/status")
def scan_status():
    vulns = scan_state["results"]["vulnerabilities"]
    return jsonify({
        "running": scan_state["running"],
        "target": scan_state["target"],
        "scan_id": scan_state["scan_id"],
        "vuln_count": len(vulns),
        "asset_count": len(scan_state["results"]["assets"]),
        "log_count": len(scan_state["logs"]),
        "start_time": scan_state["start_time"],
        "progress": scan_state["progress"],
        "total_targets": scan_state["total_targets"],
        "scan_types": scan_state["scan_types"],
        "critical": len([v for v in vulns if v["severity"] == "Critical"]),
        "high": len([v for v in vulns if v["severity"] == "High"]),
    })


@app.route("/api/logs")
def get_logs():
    offset = int(request.args.get("offset", 0))
    return jsonify({
        "logs": scan_state["logs"][offset:],
        "total": len(scan_state["logs"]),
        "running": scan_state["running"],
    })


@app.route("/api/vulnerabilities")
def get_vulnerabilities():
    sev_filter = request.args.get("severity", "")
    vtype_filter = request.args.get("type", "")
    vulns = scan_state["results"]["vulnerabilities"]
    if sev_filter:
        vulns = [v for v in vulns if v["severity"].lower() == sev_filter.lower()]
    if vtype_filter:
        vulns = [v for v in vulns if vtype_filter.lower() in v["type"].lower()]
    return jsonify(vulns)


@app.route("/api/assets")
def get_assets():
    return jsonify(scan_state["results"]["assets"])


@app.route("/api/history")
def get_history():
    return jsonify(scan_state["history"])


@app.route("/api/scan/clear", methods=["POST"])
def clear_results():
    if scan_state["running"]:
        return jsonify({"error": "Cannot clear while scan is running"}), 400
    history = scan_state["history"]
    scan_state.update({
        "logs": [], "results": {"assets": [], "vulnerabilities": []},
        "start_time": None, "target": None, "scan_id": None,
        "progress": 0, "total_targets": 0, "history": history,
    })
    return jsonify({"status": "cleared"})


# ── Reports ────────────────────────────────────────────────
def _report_dir():
    d = os.path.join(os.path.dirname(__file__), "reports")
    os.makedirs(d, exist_ok=True)
    return d


@app.route("/api/reports/html")
def report_html():
    from core.reporter import Reporter
    path = os.path.join(_report_dir(), f"report_{int(time.time())}.html")
    Reporter(scan_state).generate_html_to_file(path)
    return send_file(path, as_attachment=True, download_name="autovulnx_report.html")


@app.route("/api/reports/txt")
def report_txt():
    from core.reporter import Reporter
    path = os.path.join(_report_dir(), f"report_{int(time.time())}.txt")
    with open(path, "w") as f:
        f.write(Reporter(scan_state).generate_txt())
    return send_file(path, as_attachment=True, download_name="autovulnx_report.txt")


@app.route("/api/reports/csv")
def report_csv():
    from core.reporter import Reporter
    path = os.path.join(_report_dir(), f"report_{int(time.time())}.csv")
    with open(path, "w", newline="") as f:
        f.write(Reporter(scan_state).generate_csv())
    return send_file(path, as_attachment=True, download_name="autovulnx_report.csv")


@app.route("/api/reports/pdf")
def report_pdf():
    from core.reporter import Reporter
    path = os.path.join(_report_dir(), f"report_{int(time.time())}.pdf")
    Reporter(scan_state).generate_pdf(path)
    return send_file(path, as_attachment=True, download_name="autovulnx_report.pdf")


if __name__ == "__main__":
    os.makedirs("reports", exist_ok=True)
    os.makedirs("logs", exist_ok=True)
    app.run(debug=config.DEBUG, host=config.HOST, port=config.PORT)