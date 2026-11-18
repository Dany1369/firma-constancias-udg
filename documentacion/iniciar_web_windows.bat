@echo off
chcp 65001 >nul
title Constancias firmadas - servidor local
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" (
  echo Primero ejecute documentacion\instalar_windows.bat
  pause & exit /b 1
)
".venv\Scripts\python.exe" web\app.py --abrir %*
pause
