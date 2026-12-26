@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto hata
".venv\Scripts\python.exe" sunucu.py
if errorlevel 1 goto hata
exit /b 0
:hata
echo Kurulumu, ag_dinleyici.exe ve 8100 portunu kontrol edin.
pause
exit /b 1
