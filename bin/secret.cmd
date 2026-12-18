@echo off
rem secret for PowerShell and cmd on Windows: hands over to scripts\secret.ps1 (Windows Credential Manager)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\scripts\secret.ps1" %*
exit /b %ERRORLEVEL%
