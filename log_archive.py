#!/usr/bin/env python3
"""Lưu trữ, kiểm tra toàn vẹn và xoay vòng (retention) logs.
- archive : lấy logs MỚI từ Log Server, nén .jsonl.gz, ghi vào manifest.json (chuỗi băm HMAC-SHA256)
- verify  : phát hiện tệp bị sửa/xóa và manifest bị sửa/xóa mục (hash-chain)
- purge   : xóa tệp quá hạn lưu giữ (RETENTION_DAYS), giữ lại dấu vết trong manifest
Dùng:  python log_archive.py archive | verify | purge [--days N] | list"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

import soar_config as cfg  # nạp .env trước khi đọc biến môi trường bên dưới

ARCHIVE_DIR = Path(os.getenv("ARCHIVE_DIR", "archive"))
MANIFEST = ARCHIVE_DIR / "manifest.json"
SECRET = os.getenv("ARCHIVE_SECRET", "change-this-archive-secret").encode()
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "30"))
FETCH_LIMIT = 1000
GENESIS = "0" * 64


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load() -> dict:
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {"entries": []}


def _save(m: dict) -> None:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(m, ensure_ascii=False, indent=1), encoding="utf-8")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _chain(prev: str, e: dict) -> str:
    msg = "|".join([prev, e["file"], e["sha256"], str(e["count"]), str(e["max_id"]), e["created_at"]])
    return hmac.new(SECRET, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def archive_now() -> dict:
    m = _load()
    last_id = max((e["max_id"] for e in m["entries"]), default=0)
    r = requests.get(f"{cfg.LOG_SERVER_URL}/api/logs", params={"limit": FETCH_LIMIT}, timeout=8)
    r.raise_for_status()
    logs = sorted((l for l in r.json().get("logs", []) if l.get("id", 0) > last_id), key=lambda l: l["id"])
    if not logs:
        return {"status": "nothing_new", "detail": "Không có log mới kể từ lần lưu trữ trước"}

    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    created = _now()
    name = f"logs_{created.strftime('%Y%m%d_%H%M%S')}_id{logs[0]['id']}-{logs[-1]['id']}.jsonl.gz"
    path = ARCHIVE_DIR / name
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for l in logs:
            f.write(json.dumps(l, ensure_ascii=False, sort_keys=True) + "\n")

    entry = {"file": name, "sha256": sha256_file(path), "count": len(logs), "max_id": logs[-1]["id"],
             "created_at": created.isoformat(timespec="seconds"), "purged": False}
    prev = m["entries"][-1]["chain"] if m["entries"] else GENESIS
    entry["prev"] = prev
    entry["chain"] = _chain(prev, entry)
    m["entries"].append(entry)
    _save(m)
    return {"status": "archived", "file": name, "count": len(logs), "sha256": entry["sha256"]}


def verify_all() -> list[dict]:
    """Trả về danh sách mục kèm trạng thái: OK / TAMPERED / MISSING / CHAIN_BROKEN / PURGED."""
    m = _load()
    out, prev = [], GENESIS
    for e in m["entries"]:
        path = ARCHIVE_DIR / e["file"]
        chain_ok = e.get("prev") == prev and hmac.compare_digest(_chain(e.get("prev", ""), e), e.get("chain", ""))
        if not chain_ok:
            status, detail = "CHAIN_BROKEN", "Manifest bị sửa hoặc có mục bị xóa/chèn"
        elif e.get("purged"):
            status, detail = "PURGED", "Đã xóa theo chính sách lưu giữ"
        elif not path.exists():
            status, detail = "MISSING", "Tệp lưu trữ không còn tồn tại"
        elif sha256_file(path) != e["sha256"]:
            status, detail = "TAMPERED", "Mã băm SHA-256 không khớp: tệp đã bị sửa"
        else:
            status, detail = "OK", "Toàn vẹn"
        out.append({"file": e["file"], "count": e["count"], "created_at": e["created_at"],
                    "size": path.stat().st_size if path.exists() else 0, "sha256": e["sha256"],
                    "status": status, "detail": detail})
        prev = e.get("chain", prev)
    return out


def purge_old(days: int | None = None) -> list[str]:
    days = RETENTION_DAYS if days is None else days
    limit = _now() - timedelta(days=days)
    m, removed = _load(), []
    for e in m["entries"]:
        if not e.get("purged") and datetime.fromisoformat(e["created_at"]) < limit:
            p = ARCHIVE_DIR / e["file"]
            if p.exists():
                p.unlink()
            e["purged"] = True
            removed.append(e["file"])
    _save(m)
    return removed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["archive", "verify", "purge", "list"])
    ap.add_argument("--days", type=int, help="Số ngày lưu giữ (mặc định RETENTION_DAYS)")
    a = ap.parse_args()
    if a.cmd == "archive":
        print(json.dumps(archive_now(), ensure_ascii=False, indent=1))
    elif a.cmd in ("verify", "list"):
        res = verify_all()
        for r in res:
            print(f"[{r['status']:<12}] {r['file']}  ({r['count']} logs)  {r['detail']}")
        if not res:
            print("(chưa có bản lưu trữ)")
        return 1 if a.cmd == "verify" and any(r["status"] in ("TAMPERED", "MISSING", "CHAIN_BROKEN") for r in res) else 0
    else:
        print("Đã xóa:", purge_old(a.days) or "(không có tệp quá hạn)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
