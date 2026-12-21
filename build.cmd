@echo off
rem Builds HermesSpyWhileIWork.exe with the Flat Assembler (FASM).
rem Place fasm.exe in this folder or on PATH. https://flatassembler.net
where fasm.exe >nul 2>nul
if %errorlevel%==0 (
  fasm.exe HermesSpyWhileIWork.asm HermesSpyWhileIWork.exe
) else if exist FASM.EXE (
  FASM.EXE HermesSpyWhileIWork.asm HermesSpyWhileIWork.exe
) else (
  echo fasm.exe not found. Download FASM and put it here or on PATH.
  exit /b 1
)
