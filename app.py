from flask import Flask, render_template, request, jsonify
from log_parser import parse_cowrie_log, get_attack_summary, enrich_ips
import os

app = Flask(__name__)

SAMPLE_LOG = '''{"eventid":"cowrie.session.connect","src_ip":"5.151.133.11","src_port":39558,"dst_ip":"10.0.0.110","dst_port":2222,"session":"832a6d1142fa","protocol":"ssh","message":"New connection: 5.151.133.11:39558 (10.0.0.110:2222) [session: 832a6d1142fa]","sensor":"honeypot-server","timestamp":"2026-04-06T16:35:41.047737Z"}
{"eventid":"cowrie.session.closed","duration":"0.0","message":"Connection lost after 0.0 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T16:35:41.056517Z","src_ip":"5.151.133.11","session":"832a6d1142fa","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"39.97.54.189","src_port":34812,"dst_ip":"10.0.0.110","dst_port":2222,"session":"8ca8d015c482","protocol":"ssh","message":"New connection: 39.97.54.189:34812 (10.0.0.110:2222) [session: 8ca8d015c482]","sensor":"honeypot-server","timestamp":"2026-04-06T17:08:21.196443Z"}
{"eventid":"cowrie.client.version","version":"SSH-2.0-libssh2_1.11.1","message":"Remote SSH version: SSH-2.0-libssh2_1.11.1","sensor":"honeypot-server","timestamp":"2026-04-06T17:08:21.342147Z","src_ip":"39.97.54.189","session":"8ca8d015c482","protocol":"ssh"}
{"eventid":"cowrie.session.closed","duration":"120.1","message":"Connection lost after 120.1 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T17:10:21.298202Z","src_ip":"39.97.54.189","session":"8ca8d015c482","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"101.34.75.18","src_port":59996,"dst_ip":"10.0.0.110","dst_port":2222,"session":"ba75613a4bca","protocol":"ssh","message":"New connection: 101.34.75.18:59996 (10.0.0.110:2222) [session: ba75613a4bca]","sensor":"honeypot-server","timestamp":"2026-04-06T18:37:06.410322Z"}
{"eventid":"cowrie.client.version","version":"SSH-2.0-libssh2_1.11.1","message":"Remote SSH version: SSH-2.0-libssh2_1.11.1","sensor":"honeypot-server","timestamp":"2026-04-06T18:37:06.461710Z","src_ip":"101.34.75.18","session":"ba75613a4bca","protocol":"ssh"}
{"eventid":"cowrie.session.closed","duration":"120.1","message":"Connection lost after 120.1 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T18:39:06.512270Z","src_ip":"101.34.75.18","session":"ba75613a4bca","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"167.94.146.57","src_port":54090,"dst_ip":"10.0.0.110","dst_port":2222,"session":"ccff876b428d","protocol":"ssh","message":"New connection: 167.94.146.57:54090 (10.0.0.110:2222) [session: ccff876b428d]","sensor":"honeypot-server","timestamp":"2026-04-06T19:03:44.599444Z"}
{"eventid":"cowrie.session.closed","duration":"3.0","message":"Connection lost after 3.0 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T19:03:47.600611Z","src_ip":"167.94.146.57","session":"ccff876b428d","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"167.94.146.57","src_port":43918,"dst_ip":"10.0.0.110","dst_port":2222,"session":"86f93cdbf44e","protocol":"ssh","message":"New connection: 167.94.146.57:43918 (10.0.0.110:2222) [session: 86f93cdbf44e]","sensor":"honeypot-server","timestamp":"2026-04-06T19:03:50.733124Z"}
{"eventid":"cowrie.client.version","version":"SSH-2.0-Go","message":"Remote SSH version: SSH-2.0-Go","sensor":"honeypot-server","timestamp":"2026-04-06T19:03:50.734167Z","src_ip":"167.94.146.57","session":"86f93cdbf44e","protocol":"ssh"}
{"eventid":"cowrie.session.closed","duration":"15.0","message":"Connection lost after 15.0 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T19:04:05.739706Z","src_ip":"167.94.146.57","session":"86f93cdbf44e","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"142.93.14.161","src_port":54726,"dst_ip":"10.0.0.110","dst_port":2222,"session":"dddc023ad6b7","protocol":"ssh","message":"New connection: 142.93.14.161:54726 (10.0.0.110:2222) [session: dddc023ad6b7]","sensor":"honeypot-server","timestamp":"2026-04-06T19:33:02.019833Z"}
{"eventid":"cowrie.client.version","version":"SSH-2.0-Go","message":"Remote SSH version: SSH-2.0-Go","sensor":"honeypot-server","timestamp":"2026-04-06T19:33:02.743437Z","src_ip":"142.93.14.161","session":"dddc023ad6b7","protocol":"ssh"}
{"eventid":"cowrie.login.success","username":"root","password":"ankurkudintzi","message":"login attempt [root/ankurkudintzi] succeeded","sensor":"honeypot-server","timestamp":"2026-04-06T19:33:04.988069Z","src_ip":"142.93.14.161","session":"dddc023ad6b7","protocol":"ssh"}
{"eventid":"cowrie.session.closed","duration":"3.4","message":"Connection lost after 3.4 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T19:33:05.428242Z","src_ip":"142.93.14.161","session":"dddc023ad6b7","protocol":"ssh"}
{"eventid":"cowrie.login.failed","username":"admin","password":"admin123","message":"login attempt [admin/admin123] failed","sensor":"honeypot-server","timestamp":"2026-04-06T19:45:00.000000Z","src_ip":"221.228.10.71","session":"aabbcc112233","protocol":"ssh"}
{"eventid":"cowrie.session.connect","src_ip":"221.228.10.71","src_port":12345,"dst_ip":"10.0.0.110","dst_port":2222,"session":"aabbcc112233","protocol":"ssh","message":"New connection: 221.228.10.71:12345","sensor":"honeypot-server","timestamp":"2026-04-06T19:44:58.000000Z"}
{"eventid":"cowrie.session.closed","duration":"5.0","message":"Connection lost after 5.0 seconds","sensor":"honeypot-server","timestamp":"2026-04-06T19:45:03.000000Z","src_ip":"221.228.10.71","session":"aabbcc112233","protocol":"ssh"}'''

def load_logs():
    local_path = os.path.join(os.path.dirname(__file__), "cowrie.json")
    if os.path.exists(local_path):
        with open(local_path, "r") as f:
            return f.read()
    return SAMPLE_LOG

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

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)