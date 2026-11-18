@echo off
chcp 65001 >nul
title Instalacion - Constancias firmadas
cd /d "%~dp0.."

set "PY=python"
where python >nul 2>nul || set "PY=py -3"
%PY% --version >nul 2>nul || (
  echo [ERROR] No se encontro Python 3. Instalelo desde https://www.python.org/downloads/
  echo         marcando "Add python.exe to PATH".
  pause & exit /b 1
)

echo [1/4] Creando entorno virtual .venv ...
if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv || (echo [ERROR] No se pudo crear el entorno & pause & exit /b 1)

echo [2/4] Instalando dependencias ...
".venv\Scripts\python.exe" -m pip install --upgrade pip -q
".venv\Scripts\python.exe" -m pip install -r requirements.txt -q || (echo [ERROR] Fallo pip install & pause & exit /b 1)

echo [3/4] Generando PDFs de prueba ...
".venv\Scripts\python.exe" docs_prueba\generar_pdfs.py

echo [4/4] Ejecutando pruebas ...
".venv\Scripts\python.exe" -m pytest -q

echo.
echo Instalacion terminada. Ejecute documentacion\iniciar_web_windows.bat
pause
