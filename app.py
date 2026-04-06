from flask import Flask, render_template, request, jsonify
from log_parser import parse_cowrie_log, get_attack_summary, enrich_ips
import subprocess
import os

app = Flask(__name__)

SSH_KEY = r"C:\Users\dhill\Downloads\ssh-key-2026-04-05.key"
SERVER_IP = "92.4.78.110"
SERVER_USER = "ubuntu"
LOG_PATH = "/home/ubuntu/cowrie/var/log/cowrie/cowrie.json"

def fetch_logs_from_server():
    try:
        result = subprocess.run(
            ["ssh", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no",
             f"{SERVER_USER}@{SERVER_IP}", f"cat {LOG_PATH}"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout:
            return result.stdout
        return None
    except Exception as e:
        print(f"SSH error: {e}")
        return None

def load_logs():
    log_data = fetch_logs_from_server()
    if log_data:
        return log_data
    local_path = os.path.join(os.path.dirname(__file__), "cowrie.json")
    if os.path.exists(local_path):
        with open(local_path, "r") as f:
            return f.read()
    return ""

@app.route("/")
def index():
    log_data = load_logs()
    if not log_data:
        return render_template("index.html", error="No log data available", summary=None)
    
    events = parse_cowrie_log(log_data)
    summary = get_attack_summary(events)
    enriched = enrich_ips(summary["unique_ips"])
    
    return render_template("index.html", 
                         summary=summary,
                         enriched=enriched,
                         error=None)

@app.route("/api/summary")
def api_summary():
    log_data = load_logs()
    if not log_data:
        return jsonify({"error": "No log data"})
    events = parse_cowrie_log(log_data)
    summary = get_attack_summary(events)
    return jsonify(summary)

@app.route("/api/refresh")
def refresh():
    log_data = fetch_logs_from_server()
    if log_data:
        with open("cowrie.json", "w") as f:
            f.write(log_data)
        return jsonify({"status": "success", "message": "Logs refreshed from server"})
    return jsonify({"status": "error", "message": "Could not fetch logs from server"})

if __name__ == "__main__":
    app.run(debug=True)