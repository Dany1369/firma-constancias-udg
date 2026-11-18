#!/usr/bin/env bash
# Inicia la app web local en http://127.0.0.1:5000 y abre el navegador.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x .venv/bin/python ] || { echo "Primero ejecute: bash documentacion/instalar_linux_mac.sh"; exit 1; }
exec .venv/bin/python web/app.py --abrir "$@"
