@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
if not exist ".venv\Scripts\python.exe" goto hata
".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto hata
if not defined NPCAP_SDK set "NPCAP_SDK=%SystemDrive%\Npcap-SDK"
gcc main.c -o ag_dinleyici.exe -I"%NPCAP_SDK%\Include" -L"%NPCAP_SDK%\Lib\x64" -lwpcap -lPacket -lws2_32 -Wall || goto hata
if not exist "tubitak\node_modules\.bin\vite.cmd" call npm --prefix tubitak ci
call npm --prefix tubitak run build || goto hata
call Baslat.cmd
exit /b
:hata
echo Derleme durdu. Yukaridaki hata mesajini kontrol edin.
pause
exit /b 1
