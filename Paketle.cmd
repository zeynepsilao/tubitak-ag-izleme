@echo off
setlocal
cd /d "%~dp0"
set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=ISCC.exe"
if not exist "tubitak\dist\index.html" goto hata
if not exist "ag_dinleyici.exe" goto hata
".venv\Scripts\python.exe" -m pip install "pyinstaller>=6,<7" || goto hata
".venv\Scripts\python.exe" -m PyInstaller --clean --noconfirm --onedir --console --name AgIzleme --collect-submodules uvicorn --collect-submodules websockets --add-binary "ag_dinleyici.exe;." --add-data "tubitak\dist;tubitak\dist" sunucu.py || goto hata
"%ISCC%" AgIzleme.iss || goto hata
exit /b 0
:hata
echo Kur.cmd ve Inno Setup 6 kurulumunu kontrol edin.
pause
exit /b 1
