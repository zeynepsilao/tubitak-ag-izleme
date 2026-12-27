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
set "HAT_KLASORU=%~dp0..\bankloganomaly"
set "MODEL_PAKETI=%ORTAM%\model\random_forest.joblib"
if not exist "%HAT_KLASORU%\anomaly_pipeline.py" (
    echo Eksik depo. Proje klasorunde bir kez su komutu calistirin:
    echo git clone https://github.com/mamakatas/bankloganomaly.git ..\bankloganomaly
    exit /b 1
)
"%PY%" -c "import pandas,numpy,fastapi,uvicorn,pydantic,sklearn,joblib; assert pandas.__version__.startswith('2.') and pydantic.__version__.startswith('2.')" 2>nul
if errorlevel 1 (
    "%PY%" -m pip install --only-binary=:all: "pandas>=2.1,<3" "numpy>=1.26,<3" "fastapi>=0.110" "uvicorn>=0.29" "pydantic>=2.6,<3" "scikit-learn>=1.4,<2" "joblib>=1.3,<2" || exit /b 1
)
if /i "%~1"=="egit" goto egit
if not exist "%MODEL_PAKETI%" echo Model yok. Oturum analizi ve ARP kurallari etkin.
"%PY%" -m uvicorn analiz_koprusu:app --app-dir "%SERVIS%" --host 127.0.0.1 --port 8200
exit /b %errorlevel%

:egit
if exist "%MODEL_PAKETI%" (
    echo Mevcut model korunuyor. Egitim baslatilmadi.
    exit /b 1
)
pushd "%HAT_KLASORU%" || exit /b 1
set "LOKY_MAX_CPU_COUNT=2"
set "CIKTI=%ORTAM%\egitim-%RANDOM%-%RANDOM%"
"%PY%" anomaly_pipeline.py --output-dir "%CIKTI%"
set "SONUC=%errorlevel%"
popd
if not "%SONUC%"=="0" exit /b %SONUC%
if not exist "%CIKTI%\random_forest.joblib" exit /b 1
if exist "%ORTAM%\model" exit /b 1
ren "%CIKTI%" model || exit /b 1
echo Egitim tamamlandi. Servisi AnalizTest.cmd ile baslatin.
