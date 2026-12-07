#!/usr/bin/env python3
"""Server GIẢ để TV3 thử dashboard/SOAR khi chưa kết nối được máy của TV1, TV2.
Chạy: python mock_servers.py   (Log Server giả cổng 8000, Target API giả cổng 5001)
Trong .env: LOG_SERVER_URL=http://127.0.0.1:8000  TARGET_API_URL=http://127.0.0.1:5001
Tạo cảnh báo thử: mở http://127.0.0.1:8000/demo/alert?type=SSH_BRUTE_FORCE  (hoặc SQL_INJECTION)"""
import os, threading
from datetime import datetime, timezone
from flask import Flask, jsonify, request

KEY = os.getenv("RESPONSE_API_KEY", "change-this-response-api-key")
ALERTS, LOGS, BLOCKED = [], [], []
logsrv, target = Flask("logsrv"), Flask("target")


def now(): return datetime.now(timezone.utc).isoformat()


import random
from datetime import timedelta
PATHS = ["/", "/index.html", "/about", "/login", "/api/items", "/static/app.js", "/admin"]


def add_log(source, ip, etype, user=None, method=None, path=None, status=None, minutes_ago=0):
    ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago, seconds=random.randint(0, 50))).isoformat(timespec="seconds")
    if source == "ssh":
        raw = ("%s sshd[1234]: Failed password for %s from %s port 54321 ssh2" if etype == "ssh_failed_login"
               else "%s sshd[1234]: Accepted password for %s from %s port 54321 ssh2") % (ts, user, ip)
    else:
        raw = '%s - - [%s] "%s %s HTTP/1.1" %s 612' % (ip, ts, method, path, status)
    LOGS.append({"id": len(LOGS) + 1, "host": "ubuntu-target", "source": source, "timestamp": ts, "src_ip": ip,
                 "username": user, "event_type": etype, "http_method": method, "http_path": path,
                 "status_code": status, "raw_log": raw, "created_at": ts})


def traffic(n=40):
    ips = ["192.168.0.10", "192.168.0.11", "192.168.0.12", "192.168.0.50"]
    for _ in range(n):
        m = random.randint(0, 19)
        if random.random() < 0.3:
            ok = random.random() < 0.6
            add_log("ssh", random.choice(ips), "ssh_login_success" if ok else "ssh_failed_login",
                    random.choice(["ubuntu", "admin", "root"]), minutes_ago=m)
        else:
            add_log("nginx", random.choice(ips), "web_request", None, "GET", random.choice(PATHS),
                    random.choice([200, 200, 200, 304, 404]), minutes_ago=m)


def add_alert(atype, ip):
    n = len(ALERTS) + 1
    detail = ("Phát hiện 5 lần đăng nhập SSH thất bại từ %s trong 60s" % ip) if atype == "SSH_BRUTE_FORCE" \
        else "Phát hiện chuỗi SQL Injection trong URL từ %s" % ip
    ALERTS.append({"id": n, "alert_type": atype, "severity": "HIGH", "src_ip": ip, "host": "ubuntu-target",
                   "source": "ssh" if atype == "SSH_BRUTE_FORCE" else "nginx", "detail": detail,
                   "raw_log": "demo", "created_at": now()})
    if atype == "SSH_BRUTE_FORCE":
        for _ in range(5):
            add_log("ssh", ip, "ssh_failed_login", "root")
    else:
        add_log("nginx", ip, "web_request", None, "GET", "/?id=1%27%20OR%20%271%27=%271", 200)


@logsrv.get("/api/stats")
def stats():
    by = {}
    for a in ALERTS: by[a["alert_type"]] = by.get(a["alert_type"], 0) + 1
    return jsonify(total_logs=len(LOGS), total_alerts=len(ALERTS), ssh_failed_logs=0, alerts_by_type=by)


@logsrv.get("/api/alerts")
def alerts():
    since = request.args.get("since_id", type=int)
    if since is not None:
        L = [a for a in ALERTS if a["id"] > since]
    else:
        L = sorted(ALERTS, key=lambda a: -a["id"])[:request.args.get("limit", 50, type=int)]
    return jsonify(count=len(L), alerts=L)


@logsrv.get("/api/logs")
def logs():
    L = [l for l in LOGS if request.args.get("source") in (None, "", l["source"])]
    L = sorted(L, key=lambda a: -a["id"])[:request.args.get("limit", 50, type=int)]
    return jsonify(count=len(L), logs=L)


@logsrv.get("/demo/traffic")
def demo_traffic():
    traffic(request.args.get("n", 40, type=int))
    return "Đã tạo log bình thường (SSH + Nginx)."


@logsrv.get("/demo/alert")
def demo():
    add_alert(request.args.get("type", "SSH_BRUTE_FORCE"), request.args.get("ip", "192.168.56.103"))
    return "Đã tạo cảnh báo giả. Dashboard sẽ hiện sau vài giây."


def auth_ok(): return request.headers.get("X-API-Key") == KEY


@target.get("/health")
def health(): return jsonify(status="ok", service="mock-target")


@target.get("/api/blocked")
def blocked():
    if not auth_ok(): return jsonify(status="unauthorized"), 401
    return jsonify(status="ok", count=len(BLOCKED), blocked_ips=BLOCKED)


@target.post("/api/block")
def block():
    if not auth_ok(): return jsonify(status="unauthorized"), 401
    ip = (request.get_json(silent=True) or {}).get("ip")
    if ip in BLOCKED: return jsonify(status="already_blocked", ip=ip)
    BLOCKED.append(ip); return jsonify(status="blocked", ip=ip)


@target.post("/api/unblock")
def unblock():
    if not auth_ok(): return jsonify(status="unauthorized"), 401
    ip = (request.get_json(silent=True) or {}).get("ip")
    if ip in BLOCKED: BLOCKED.remove(ip); return jsonify(status="unblocked", ip=ip)
    return jsonify(status="not_blocked", ip=ip)


if __name__ == "__main__":
    traffic(60)
    add_alert("SQL_INJECTION", "192.168.56.103")
    threading.Thread(target=lambda: target.run(host="127.0.0.1", port=5001), daemon=True).start()
    print("Mock Log Server :8000 | Mock Target API :5001 (Ctrl+C để dừng)")
    logsrv.run(host="127.0.0.1", port=8000)
