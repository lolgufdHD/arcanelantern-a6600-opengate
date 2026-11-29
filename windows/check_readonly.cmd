@echo off
rem A6600 (firmware 1.10) kit 1 v1: service-mode file check. Protocol confirmed by static analysis
rem (a6600/analysis/FINDINGS.md), but NEVER YET RUN ON AN A6600. No camera file, setting or memory is written.
rem For the real run this launcher passes --first-hardware-run. Use selftest.cmd / dry_run.cmd to check offline.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
set /p FWV=Firmware version shown in the camera's menu (Setup, Version), e.g. 1.10:
".venv\Scripts\python.exe" -I -B "tools\camera_tests\K1_readonly\m6_check.py" --go --firmware-shown %FWV% --first-hardware-run %*
echo.
echo The results are in windows\camera_private (newest M6K1v1 folder). Zip that folder and send it back.
pause
