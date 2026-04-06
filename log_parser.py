import json
import requests
from datetime import datetime
from collections import defaultdict

def parse_cowrie_log(log_data):
    events = []
    for line in log_data.strip().split('\n'):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            events.append(event)
        except json.JSONDecodeError:
            continue
    return events

def get_attack_summary(events):
    summary = {
        "total_connections": 0,
        "unique_ips": set(),
        "successful_logins": 0,
        "failed_logins": 0,
        "commands_run": 0,
        "countries": defaultdict(int),
        "top_usernames": defaultdict(int),
        "top_passwords": defaultdict(int),
        "top_ips": defaultdict(int),
        "ssh_clients": defaultdict(int),
        "timeline": defaultdict(int),
        "login_attempts": [],
        "commands": [],
        "sessions": {}
    }

    for event in events:
        eventid = event.get("eventid", "")
        src_ip = event.get("src_ip", "")
        timestamp = event.get("timestamp", "")

        if eventid == "cowrie.session.connect":
            summary["total_connections"] += 1
            if src_ip:
                summary["unique_ips"].add(src_ip)
                summary["top_ips"][src_ip] += 1
            if timestamp:
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    hour = dt.strftime("%Y-%m-%d %H:00")
                    summary["timeline"][hour] += 1
                except:
                    pass

        elif eventid == "cowrie.login.success":
            summary["successful_logins"] += 1
            username = event.get("username", "")
            password = event.get("password", "")
            if username:
                summary["top_usernames"][username] += 1
            if password:
                summary["top_passwords"][password] += 1
            summary["login_attempts"].append({
                "ip": src_ip,
                "username": username,
                "password": password,
                "success": True,
                "timestamp": timestamp
            })

        elif eventid == "cowrie.login.failed":
            summary["failed_logins"] += 1
            username = event.get("username", "")
            password = event.get("password", "")
            if username:
                summary["top_usernames"][username] += 1
            if password:
                summary["top_passwords"][password] += 1
            summary["login_attempts"].append({
                "ip": src_ip,
                "username": username,
                "password": password,
                "success": False,
                "timestamp": timestamp
            })

        elif eventid == "cowrie.command.input":
            summary["commands_run"] += 1
            summary["commands"].append({
                "ip": src_ip,
                "command": event.get("input", ""),
                "timestamp": timestamp
            })

        elif eventid == "cowrie.client.version":
            version = event.get("version", "")
            if version:
                summary["ssh_clients"][version] += 1

    summary["unique_ips"] = list(summary["unique_ips"])
    summary["top_ips"] = dict(sorted(summary["top_ips"].items(), key=lambda x: x[1], reverse=True)[:10])
    summary["top_usernames"] = dict(sorted(summary["top_usernames"].items(), key=lambda x: x[1], reverse=True)[:10])
    summary["top_passwords"] = dict(sorted(summary["top_passwords"].items(), key=lambda x: x[1], reverse=True)[:10])
    summary["ssh_clients"] = dict(sorted(summary["ssh_clients"].items(), key=lambda x: x[1], reverse=True)[:5])
    summary["timeline"] = dict(sorted(summary["timeline"].items()))

    return summary

def get_ip_info(ip):
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "country_code": data.get("countryCode", ""),
                    "city": data.get("city", "Unknown"),
                    "org": data.get("org", "Unknown"),
                    "lat": data.get("lat", 0),
                    "lon": data.get("lon", 0)
                }
    except:
        pass
    return {"country": "Unknown", "country_code": "", "city": "Unknown", "org": "Unknown", "lat": 0, "lon": 0}

def enrich_ips(ip_list):
    enriched = {}
    for ip in ip_list[:20]:
        enriched[ip] = get_ip_info(ip)
    return enriched