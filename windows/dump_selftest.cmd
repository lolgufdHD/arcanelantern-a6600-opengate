@echo off
rem Offline self-test of the partition dumper. No camera, sends nothing.
cd /d "%~dp0"
".venv\Scripts\python.exe" -I -B "tools\camera_tests\K3_partition_read\m6_dump.py" --selftest
pause
