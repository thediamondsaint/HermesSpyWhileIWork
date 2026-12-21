@echo off
rem Starts the bot. Copy config.example.ini to config.ini and edit it first.
cd /d "%~dp0"
if not exist config.ini (
  echo config.ini missing. Copy config.example.ini to config.ini and edit it.
  exit /b 1
)
if not exist HermesSpyWhileIWork.exe (
  call build.cmd || exit /b 1
)
HermesSpyWhileIWork.exe
