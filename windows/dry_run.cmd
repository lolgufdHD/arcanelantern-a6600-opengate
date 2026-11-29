@echo off
rem Lists exactly what the read-only check would send, against a simulated camera. Needs no camera and sends nothing.
cd /d "%~dp0"
".venv\Scripts\python.exe" -I -B "tools\camera_tests\K1_readonly\m6_check.py" --dry-run
pause
