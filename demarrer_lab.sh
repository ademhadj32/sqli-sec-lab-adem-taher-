#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v php >/dev/null 2>&1; then
  echo "[ERREUR] PHP 8+ introuvable. Installez PHP 8 ou lancez : docker compose up -d --build"
  exit 1
fi

echo "=================================================="
echo "  SQLi SEC LAB - Demarrage local (SQLite)"
echo "  URL : http://127.0.0.1:8000"
echo "  Arret : Ctrl+C"
echo "=================================================="

php -S 127.0.0.1:8000 -t public
