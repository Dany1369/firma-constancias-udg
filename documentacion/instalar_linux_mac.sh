#!/usr/bin/env bash
# Instalación del prototipo de constancias firmadas (Linux / macOS)
set -euo pipefail
cd "$(dirname "$0")/.."

PY=$(command -v python3 || command -v python || true)
if [ -z "$PY" ]; then
  echo "[ERROR] No se encontró Python 3. Instálelo (apt/dnf/brew o python.org)."; exit 1
fi
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' \
  || { echo "[ERROR] Se requiere Python 3.10 o superior."; exit 1; }

echo "[1/4] Creando entorno virtual .venv ..."
[ -x .venv/bin/python ] || "$PY" -m venv .venv \
  || { echo "[ERROR] Instale python3-venv (Debian/Ubuntu: sudo apt install python3-venv)"; exit 1; }

echo "[2/4] Instalando dependencias ..."
.venv/bin/python -m pip install --upgrade pip -q
.venv/bin/python -m pip install -r requirements.txt -q

echo "[3/4] Generando PDFs de prueba ..."
.venv/bin/python docs_prueba/generar_pdfs.py

echo "[4/4] Ejecutando pruebas ..."
.venv/bin/python -m pytest -q

echo; echo "Instalación terminada. Ejecute: bash documentacion/iniciar_web_linux_mac.sh"
