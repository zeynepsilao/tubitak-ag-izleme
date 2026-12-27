@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "SERVIS=%~dp0..\ag-tehdit-llm"
set "ORTAM=%~dp0venv\analiz313"
set "PY=%ORTAM%\Scripts\python.exe"
if not exist "%SERVIS%\tehdit_llm\servis.py" (
    echo ag-tehdit-llm klasoru proje ile yan yana olmali.
    exit /b 1
)
if not exist "%PY%" (
    echo Python 3.13 analiz ortami olusturuluyor...
    py -3.13 -m venv "%ORTAM%" || exit /b 1
)
"%PY%" -c "import sys; print('Analiz Python:', sys.version.split()[0]); sys.exit(sys.version_info[:2] != (3, 13))"
if errorlevel 1 (
    echo venv\analiz313 icinde Python 3.13 gerekli. Panel ortami degistirilmedi.
    exit /b 1
)
set "LLM_BACKEND=sahte"
set "TAKMA_AD=1"
set "PYTHON_DOTENV_DISABLED=1"
set "IZINLI_KLASOR=%ORTAM%\analiz-test"
if not exist "%IZINLI_KLASOR%" (
    mkdir "%IZINLI_KLASOR%" || exit /b 1
)
"%PY%" -c "import pandas,numpy,fastapi,uvicorn,pydantic; assert pandas.__version__.startswith('2.') and pydantic.__version__.startswith('2.')" 2>nul
if errorlevel 1 (
    "%PY%" -m pip install --only-binary=:all: "pandas>=2.1,<3" "numpy>=1.26,<3" "fastapi>=0.110" "uvicorn>=0.29" "pydantic>=2.6,<3" || exit /b 1
)
"%PY%" -m uvicorn tehdit_llm.servis:app --app-dir "%SERVIS%" --host 127.0.0.1 --port 8200
exit /b %errorlevel%
