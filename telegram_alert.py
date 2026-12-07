#!/usr/bin/env python3
"""SOAR worker (TV3): đọc cảnh báo mới từ Log Server (TV2) -> gọi API chặn IP trên Target (TV1)
-> gửi cảnh báo Telegram. Ghi soar_events.csv để đo độ trễ phản ứng cho báo cáo."""
from __future__ import annotations

import csv
import ipaddress
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

import soar_config as cfg

CSV_PATH = Path("soar_events.csv")
CSV_HEADER = ["alert_id", "alert_type", "src_ip", "alert_created_at",
              "block_status", "blocked_at", "telegram_ok", "latency_s"]


def send_telegram(text: str) -> bool:
    """Gửi tin nhắn Telegram. Trả về False (không ném lỗi) nếu chưa cấu hình hoặc gửi thất bại."""
    if not cfg.TG_TOKEN or not cfg.TG_CHAT:
        print("[TG] Chưa cấu hình TG_TOKEN/TG_CHAT, bỏ qua gửi Telegram.")
        return False
    try:
        r = requests.post(f"https://api.telegram.org/bot{cfg.TG_TOKEN}/sendMessage",
                          json={"chat_id": cfg.TG_CHAT, "text": text}, timeout=5)
        return r.ok
    except requests.RequestException as exc:
        print(f"[TG] Lỗi gửi Telegram: {exc}")
        return False


def valid_ipv4(ip: str | None) -> bool:
    try:
        return isinstance(ip, str) and ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def block_ip(ip: str, reason: str) -> str:
    """Gọi API TV1. Trả về chuỗi trạng thái: blocked / already_blocked / forbidden / error:..."""
    try:
        r = requests.post(f"{cfg.TARGET_API_URL}/api/block",
                          json={"ip": ip, "reason": reason},
                          headers={"X-API-Key": cfg.RESPONSE_API_KEY}, timeout=5)
        return r.json().get("status", f"http_{r.status_code}")
    except (requests.RequestException, ValueError) as exc:
        return f"error: {exc}"


def log_event(row: list) -> None:
    new = not CSV_PATH.exists()
    with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(CSV_HEADER)
        w.writerow(row)


def seconds_since(iso_ts: str | None) -> str:
    """Độ trễ (giây) từ lúc tạo cảnh báo đến bây giờ."""
    try:
        t = datetime.fromisoformat(iso_ts)
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return f"{(datetime.now(timezone.utc) - t).total_seconds():.1f}"
    except (TypeError, ValueError):
        return ""


def handle_alert(alert: dict, recently_blocked: dict[str, float]) -> None:
    ip = alert.get("src_ip")
    atype = alert.get("alert_type", "UNKNOWN")
    status = "skipped"

    if not valid_ipv4(ip):
        status = "skipped_no_valid_ip"
    elif ip in cfg.WHITELIST_IPS:
        status = "skipped_whitelist"
    elif time.time() - recently_blocked.get(ip, 0) < cfg.BLOCK_COOLDOWN:
        status = "skipped_cooldown"
    else:
        status = block_ip(ip, atype)
        if status in ("blocked", "already_blocked"):
            recently_blocked[ip] = time.time()

    msg = (f"🚨 [MINI-SIEM ALERT]\n"
           f"- Loại: {atype} ({alert.get('severity')})\n"
           f"- Host: {alert.get('host')}\n"
           f"- IP tấn công: {ip}\n"
           f"- Chi tiết: {alert.get('detail')}\n"
           f"- Phản ứng SOAR: {status}")
    print(msg, "\n")
    tg_ok = send_telegram(msg)
    log_event([alert.get("id"), atype, ip, alert.get("created_at"), status,
               datetime.now(timezone.utc).isoformat(timespec="seconds"), tg_ok,
               seconds_since(alert.get("created_at"))])


def run() -> None:
    recently_blocked: dict[str, float] = {}
    last_id = None
    print(f"[SOAR] Log Server: {cfg.LOG_SERVER_URL} | Target API: {cfg.TARGET_API_URL}")
    while True:
        try:
            if last_id is None:   # lần đầu: chỉ xử lý cảnh báo phát sinh từ bây giờ
                first = requests.get(f"{cfg.LOG_SERVER_URL}/api/alerts?limit=1", timeout=5).json()
                last_id = first["alerts"][0]["id"] if first.get("alerts") else 0
                print(f"[SOAR] Theo dõi cảnh báo có id > {last_id}")
            data = requests.get(f"{cfg.LOG_SERVER_URL}/api/alerts?since_id={last_id}", timeout=5).json()
            for alert in sorted(data.get("alerts", []), key=lambda a: a["id"]):
                last_id = max(last_id, alert["id"])
                handle_alert(alert, recently_blocked)
        except (requests.RequestException, ValueError, KeyError) as exc:
            print(f"[SOAR] Lỗi kết nối Log Server: {exc}")
        time.sleep(cfg.POLL_INTERVAL)


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        print("\n[SOAR] Dừng.")
