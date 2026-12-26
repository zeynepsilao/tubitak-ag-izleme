@echo off
setlocal
cd /d "%~dp0"
set "SERVIS=%~dp0..\ag-tehdit-llm"
if not exist "%SERVIS%\tehdit_llm\servis.py" (
    echo ag-tehdit-llm klasoru proje ile yan yana olmali.
    exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
    echo Once Kur.cmd calistirin.
    exit /b 1
)
set "LLM_BACKEND=sahte"
set "TAKMA_AD=1"
set "PYTHON_DOTENV_DISABLED=1"
set "IZINLI_KLASOR=%~dp0.venv\analiz-test"
if not exist "%IZINLI_KLASOR%" mkdir "%IZINLI_KLASOR%" || exit /b 1
".venv\Scripts\python.exe" -c "import pandas,numpy" 2>nul
if errorlevel 1 (
    ".venv\Scripts\python.exe" -m pip install "pandas>=2.1,<3" "numpy>=1.26,<3" || exit /b 1
)
".venv\Scripts\python.exe" -m uvicorn tehdit_llm.servis:app --app-dir "%SERVIS%" --host 127.0.0.1 --port 8000
