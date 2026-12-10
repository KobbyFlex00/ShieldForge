@echo off
rem Runs start.ps1 without changing the machine's PowerShell script policy (the bypass applies to this run only).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
if errorlevel 1 pause
