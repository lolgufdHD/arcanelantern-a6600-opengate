@echo off
rem Offline self-test of the read-only check. Needs no camera and sends nothing.
cd /d "%~dp0"
".venv\Scripts\python.exe" -I -B "tools\camera_tests\K1_readonly\m6_check.py" --selftest
pause
