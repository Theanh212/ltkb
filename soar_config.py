"""Cấu hình dùng chung cho telegram_alert.py và dashboard.py (đọc từ biến môi trường / file .env)."""
import os
from pathlib import Path


def _load_dotenv(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

LOG_SERVER_URL = os.getenv("LOG_SERVER_URL", "http://192.168.56.102:8000").rstrip("/")
TARGET_API_URL = os.getenv("TARGET_API_URL", "http://192.168.56.101:5001").rstrip("/")
RESPONSE_API_KEY = os.getenv("RESPONSE_API_KEY", "change-this-response-api-key")

TG_TOKEN = os.getenv("TG_TOKEN", "")
TG_CHAT = os.getenv("TG_CHAT", "")

POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2"))
# Không tự động chặn các IP này (IP admin, Log Server, máy chạy dashboard...)
WHITELIST_IPS = {x.strip() for x in os.getenv(
    "SOAR_WHITELIST", "127.0.0.1,192.168.56.1,192.168.56.101,192.168.56.102").split(",") if x.strip()}
# Không chặn lặp lại cùng một IP trong khoảng này (giây)
BLOCK_COOLDOWN = int(os.getenv("BLOCK_COOLDOWN", "60"))

DASH_HOST = os.getenv("DASH_HOST", "0.0.0.0")
DASH_PORT = int(os.getenv("DASH_PORT", "5000"))
