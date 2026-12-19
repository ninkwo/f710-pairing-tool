@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0F710Tool.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
echo Exit code: %RC%  (0=ok 1=missing file 2=DFU refused 3=no receiver 4=multiple receivers 5=app exited 6=timeout)
echo Press any key to close...
pause >nul
endlocal
exit /b %RC%
