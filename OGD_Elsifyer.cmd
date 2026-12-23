@echo off
rem OGD Elsifyer SafeEngine - launcher con menu numerato; la finestra resta aperta.
setlocal
cd /d "%~dp0"
set "PY=python"
where python >nul 2>nul || set "PY=py -3"
rem Data viene trovata da sola; per un altro percorso: OGD_Elsifyer.cmd "X:\...\Fallout 4\Data"
echo  OGD Elsifyer SafeEngine
echo  [1] Italiano
echo  [2] English
echo  [0] Esci / Exit
choice /c 120 /n /m "Lingua / Language: "
if errorlevel 3 goto :eof
if errorlevel 2 (set "LANGSEL=en") else (set "LANGSEL=it")
if "%~1"=="" (%PY% "%~dp0ogd_elsifyer.py" --lang %LANGSEL% menu) else (%PY% "%~dp0ogd_elsifyer.py" --lang %LANGSEL% --data "%~1" menu)
echo.
echo Codice di uscita / Exit code: %ERRORLEVEL%
pause
