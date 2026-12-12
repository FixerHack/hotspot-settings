#!/usr/bin/env bash
# Запуск Hotspot Settings у Termux. Потрібен root.
set -e
cd "$(dirname "$0")"

if ! command -v python >/dev/null 2>&1; then
  echo "Встановлюю Python..."
  pkg install -y python
fi

if ! python -c "import flask" >/dev/null 2>&1; then
  echo "Встановлюю Flask..."
  pip install -r requirements.txt
fi

if ! su -c true >/dev/null 2>&1; then
  echo "Немає root-доступу. Надайте Termux права суперкористувача (Magisk / KernelSU)." >&2
  exit 1
fi

# Не даємо Android приспати Termux, поки працює сервер.
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true

exec python app.py
