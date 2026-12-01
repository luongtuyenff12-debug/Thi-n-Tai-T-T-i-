#!/usr/bin/env bash
# Cài đặt OLM Termux Tool trên Termux Android.
# Chạy: bash setup_termux.sh
set -e

echo "==> Cập nhật gói Termux..."
pkg update -y || true
pkg install -y python python-pip git || true

echo "==> Cài thư viện Python..."
pip install --upgrade pip || true
pip install -r "$(dirname "$0")/requirements.txt"

chmod +x "$(dirname "$0")/main.py" 2>/dev/null || true

echo
echo "==> Cài đặt xong. Chạy công cụ bằng:"
echo "    python main.py"
