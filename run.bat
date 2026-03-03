@echo off
cd /d "%~dp0"
set PYTHONPATH=%CD%
set PYTHONUNBUFFERED=1

if not exist logs mkdir logs

echo ==========================================
echo  SENTINEL TOUR - Global CTI System
echo ==========================================
echo PYTHONPATH: %PYTHONPATH%
echo.

python scheduler.py

pause