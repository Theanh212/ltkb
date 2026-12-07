#!/usr/bin/env bash
# Tạo lưu lượng BÌNH THƯỜNG (không phải tấn công) để phần Quản lý logs có dữ liệu đa dạng.
# Chạy trên máy Attacker/bất kỳ máy nào KHÔNG nằm trong blacklist. Dùng: ./normal_traffic.sh <IP_Target> [số_lần]
TARGET="${1:?Cách dùng: $0 <IP_Target> [số_lần]}"; N="${2:-30}"
for i in $(seq 1 "$N"); do
  for p in / /index.html /about /login /nonexistent; do curl -s -o /dev/null "http://$TARGET$p"; done
  sleep 1
done
echo "Xong. Với SSH: đăng nhập đúng vài lần (ssh user@$TARGET) và sai 1-2 lần (chưa đủ 5 lần để không báo động)."
