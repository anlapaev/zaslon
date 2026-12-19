@echo off
powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0zaslon.ps1" -Off
if errorlevel 1 pause
