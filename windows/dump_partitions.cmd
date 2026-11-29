@echo off
rem A6600 (firmware 1.10) kit 3: read raw flash partitions (loader/boot), READ-ONLY. Never run on an A6600 yet.
rem Same proven GET_FILE2 read path as check_readonly; writes nothing. Passes --first-hardware-run.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" ( echo Run setup.cmd first. & pause & exit /b 1 )
set /p FWV=Firmware version shown in the camera's menu (Setup, Version), e.g. 1.10:
".venv\Scripts\python.exe" -I -B "tools\camera_tests\K3_partition_read\m6_dump.py" --go --firmware-shown %FWV% --first-hardware-run %*
echo.
echo Partition images are in windows\camera_private (newest M6K3v1 folder).
pause
